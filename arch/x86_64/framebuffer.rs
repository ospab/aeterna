/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab
Framebuffer output: pixel-level control + 8x16 bitmap text rendering.
Supports scrolling, cursor tracking, tab stops and an optional pager hook
used by the terminal to pause long output ("--More--").

Colors passed to every function here are 0x00RRGGBB. They are converted to
the framebuffer's native channel layout (from the Limine colour shifts), so
red is 0xFF0000 on both xRGB and xBGR framebuffers.
*/

use core::ptr;
use super::font;

/// Framebuffer hardware info
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Framebuffer {
    pub address: *mut u32,
    pub width: u64,
    pub height: u64,
    pub pitch: u64,   // bytes per scanline
    pub bpp: u16,
    pub red_shift: u8,
    pub green_shift: u8,
    pub blue_shift: u8,
}

static mut FRAMEBUFFER: Option<Framebuffer> = None;

/// Pid of the ring-3 program that owns the screen (0 = nobody). While it is set, the console
/// keeps its text shadow up to date but draws no pixels; `release_screen` repaints.
static SCREEN_OWNER: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

#[inline(always)]
fn screen_held() -> bool {
    SCREEN_OWNER.load(core::sync::atomic::Ordering::Relaxed) != 0
}

/// Pid that owns the screen, or 0.
pub fn screen_owner() -> u32 {
    SCREEN_OWNER.load(core::sync::atomic::Ordering::Relaxed)
}

/// Give the screen to `pid`. Fails (false) if another process holds it.
pub fn acquire_screen(pid: u32) -> bool {
    SCREEN_OWNER
        .compare_exchange(0, pid, core::sync::atomic::Ordering::AcqRel, core::sync::atomic::Ordering::Relaxed)
        .is_ok()
}

/// Take the screen back from `pid` (no-op if it is not the owner) and repaint the console.
pub fn release_screen(pid: u32) -> bool {
    let ok = SCREEN_OWNER
        .compare_exchange(pid, 0, core::sync::atomic::Ordering::AcqRel, core::sync::atomic::Ordering::Relaxed)
        .is_ok();
    if ok {
        repaint();
    }
    ok
}

/// True when the framebuffer layout is already 0x00RRGGBB (no conversion).
static mut NATIVE_RGB: bool = true;

// Text cursor in pixel coordinates
static mut CURSOR_X: u64 = 0;
static mut CURSOR_Y: u64 = 0;

/// Number of times the screen has scrolled (monotonic). Lets callers that
/// remember a screen position (e.g. the prompt) notice that it moved up.
static mut SCROLLS: u64 = 0;

/// Integer scale of the 8x16 bitmap font (1 = 8x16 cells, 2 = 16x32 ...).
static mut SCALE: u64 = 1;
/// True when the scale was set by hand (`display scale`); otherwise it follows the width.
static mut SCALE_FORCED: bool = false;
/// The scale asked for by hand (valid while SCALE_FORCED).
static mut SCALE_REQ: u64 = 1;
/// Width from which the automatic scale becomes 2.
const AUTO_SCALE2_WIDTH: u64 = 2560;

/// Colour the screen was last cleared to (for cells the shadow never saw).
static mut CLEAR_BG: u32 = 0;

// Text shadow: a copy of the text drawn through `draw_char`, one cell per
// character, so the console can be redrawn after a resolution change.
// Allocated by `shadow_enable` once the heap is up; nothing is recorded before.
#[derive(Clone, Copy)]
struct Cell { ch: char, fg: u32, bg: u32 }
/// A cell whose text was drawn before the shadow existed.
const UNKNOWN: char = '\0';

static mut SHADOW: alloc::vec::Vec<Cell> = alloc::vec::Vec::new();
static mut SH_COLS: u64 = 0;
static mut SH_ROWS: u64 = 0;
static mut SHADOW_ON: bool = false;

/// Left by the last `reconfigure`, for `remap_pos`:
/// (old cell w, old cell h, rows dropped from the top, new cols, new rows).
static mut REMAP: (u64, u64, u64, u64, u64) = (8, 16, 0, 0, 0);

// ─── Pager state ────────────────────────────────────────────────────────────
static mut PAGER_HOOK: Option<fn() -> bool> = None;
static mut PAGER_LINES: u64 = 0;
static mut PAGER_SUPPRESS: bool = false;
static mut PAGER_IN_HOOK: bool = false;

/// Base glyph size (8x16 font). The real cell size is `cell_w()` x `cell_h()`.
pub const CHAR_WIDTH: u64 = font::FONT_WIDTH;
pub const CHAR_HEIGHT: u64 = font::FONT_HEIGHT;

/// Tab stop width in character cells.
const TAB_WIDTH: u64 = 8;

/// Width of one text cell in pixels (glyph width times the font scale).
#[inline(always)]
pub fn cell_w() -> u64 { unsafe { CHAR_WIDTH * SCALE } }
/// Height of one text cell in pixels.
#[inline(always)]
pub fn cell_h() -> u64 { unsafe { CHAR_HEIGHT * SCALE } }
/// Current font scale (1, 2, ...).
pub fn scale() -> u64 { unsafe { SCALE } }

/// Initialize framebuffer with raw parameters from bootloader
pub unsafe fn init(
    address: *mut u32, width: u64, height: u64, pitch: u64, bpp: u16,
    red_shift: u8, green_shift: u8, blue_shift: u8,
) {
    FRAMEBUFFER = Some(Framebuffer {
        address,
        width,
        height,
        pitch,
        bpp,
        red_shift,
        green_shift,
        blue_shift,
    });
    NATIVE_RGB = red_shift == 16 && green_shift == 8 && blue_shift == 0;
    CURSOR_X = 0;
    CURSOR_Y = 0;
}

/// Check if framebuffer is ready
pub fn is_initialized() -> bool {
    unsafe { FRAMEBUFFER.is_some() }
}

/// Redirect the kernel framebuffer to a new physical base (e.g. after SVGA II takeover).
/// Preserves the current cursor position — only replaces the target address and dimensions.
/// Call this after any hardware that takes over display output and moves the framebuffer.
pub unsafe fn redirect(address: *mut u32, width: u64, height: u64, pitch: u64) {
    if let Some(fb) = FRAMEBUFFER.as_mut() {
        fb.address = address;
        fb.width   = width;
        fb.height  = height;
        fb.pitch   = pitch;
        // bpp + colour shifts stay as Limine reported them
    } else {
        // framebuffer not yet initialised — fall back to a best-effort init
        FRAMEBUFFER = Some(Framebuffer {
            address,
            width,
            height,
            pitch,
            bpp: 32,
            red_shift: 16,
            green_shift: 8,
            blue_shift: 0,
        });
        NATIVE_RGB = true;
    }
    // Clamp cursor to new dimensions
    let chh = cell_h();
    if CURSOR_X >= width  { CURSOR_X = 0; }
    if CURSOR_Y + chh >= height {
        CURSOR_Y = (height / chh).saturating_sub(1) * chh;
    }
}

/// Convert 0x00RRGGBB to the framebuffer's native pixel value.
#[inline(always)]
fn to_native(rgb: u32) -> u32 {
    unsafe {
        if NATIVE_RGB { return rgb; }
        match FRAMEBUFFER {
            Some(fb) => {
                let r = (rgb >> 16) & 0xFF;
                let g = (rgb >> 8) & 0xFF;
                let b = rgb & 0xFF;
                (r << fb.red_shift) | (g << fb.green_shift) | (b << fb.blue_shift)
            }
            None => rgb,
        }
    }
}

/// Plot single pixel at (x, y) with colour 0x00RRGGBB.
#[inline(always)]
pub fn put_pixel(x: u64, y: u64, color: u32) {
    if screen_held() { return; }
    unsafe {
        if let Some(fb) = FRAMEBUFFER {
            if x < fb.width && y < fb.height {
                let offset = y * (fb.pitch / 4) + x;
                ptr::write_volatile(fb.address.add(offset as usize), to_native(color));
            }
        }
    }
}

/// Clear entire screen with solid color and home the cursor.
pub fn clear(color: u32) {
    let native = to_native(color);
    unsafe {
        if let Some(fb) = FRAMEBUFFER {
            let pixels_per_row = fb.pitch / 4;
            for y in 0..(if screen_held() { 0 } else { fb.height }) {
                let row_base = fb.address.add((y * pixels_per_row) as usize);
                for x in 0..fb.width {
                    ptr::write_volatile(row_base.add(x as usize), native);
                }
            }
            CURSOR_X = 0;
            CURSOR_Y = 0;
            PAGER_LINES = 0;
            CLEAR_BG = color;
            shadow_clear();
        }
    }
}

/// Draw filled rectangle
pub fn fill_rect(x: u64, y: u64, w: u64, h: u64, color: u32) {
    if screen_held() { return; }
    let native = to_native(color);
    unsafe {
        if let Some(fb) = FRAMEBUFFER {
            let pixels_per_row = fb.pitch / 4;
            let x_end = (x + w).min(fb.width);
            let y_end = (y + h).min(fb.height);
            for py in y..y_end {
                let row_base = fb.address.add((py * pixels_per_row) as usize);
                for px in x..x_end {
                    ptr::write_volatile(row_base.add(px as usize), native);
                }
            }
        }
    }
}

/// Draw single character at pixel position. The glyph is the 8x16 bitmap
/// scaled by the current integer font scale (cell = `cell_w()` x `cell_h()`).
pub fn draw_char_at(x: u64, y: u64, c: char, fg_color: u32, bg_color: u32) {
    if screen_held() { return; }
    let bitmap = match font::get_char_bitmap(c) {
        Some(b) => b,
        None => return,
    };
    let fg = to_native(fg_color);
    let bg = to_native(bg_color);
    unsafe {
        let fb = match FRAMEBUFFER {
            Some(fb) => fb,
            None => return,
        };
        let s = SCALE;
        let (cw, chh) = (CHAR_WIDTH * s, CHAR_HEIGHT * s);
        let ppr = fb.pitch / 4;
        if x + cw <= fb.width && y + chh <= fb.height {
            // Fast path: glyph fully on screen.
            for row in 0..CHAR_HEIGHT {
                let bits = bitmap[row as usize];
                for sy in 0..s {
                    let base = fb.address.add(((y + row * s + sy) * ppr + x) as usize);
                    for col in 0..CHAR_WIDTH {
                        let px = if bits & (0x80 >> col) != 0 { fg } else { bg };
                        for sx in 0..s {
                            ptr::write_volatile(base.add((col * s + sx) as usize), px);
                        }
                    }
                }
            }
        } else {
            // Clipped glyph at the screen edge.
            for row in 0..CHAR_HEIGHT {
                let bits = bitmap[row as usize];
                for sy in 0..s {
                    let py = y + row * s + sy;
                    if py >= fb.height { return; }
                    for col in 0..CHAR_WIDTH {
                        let px = if bits & (0x80 >> col) != 0 { fg } else { bg };
                        for sx in 0..s {
                            let px_x = x + col * s + sx;
                            if px_x >= fb.width { break; }
                            ptr::write_volatile(fb.address.add((py * ppr + px_x) as usize), px);
                        }
                    }
                }
            }
        }
    }
}

/// Advance the cursor to the next text line, scrolling if needed.
unsafe fn newline(fb: &Framebuffer) {
    CURSOR_X = 0;
    let chh = cell_h();
    CURSOR_Y += chh;
    if CURSOR_Y + chh > fb.height {
        scroll_up();
        CURSOR_Y = last_row_y(fb);
    }
    pager_line_done();
}

/// Called after every completed text line; runs the pager hook when a
/// screenful has been printed since the last pause.
unsafe fn pager_line_done() {
    if PAGER_IN_HOOK { return; }
    PAGER_LINES += 1;
    if let Some(hook) = PAGER_HOOK {
        let rows = screen_rows();
        if rows > 2 && PAGER_LINES >= rows - 1 {
            PAGER_IN_HOOK = true;
            let keep_going = hook();
            PAGER_IN_HOOK = false;
            PAGER_LINES = 0;
            if !keep_going {
                PAGER_SUPPRESS = true;
            }
        }
    }
}

/// Draw character at current cursor, handle newline/CR/tab, auto-wrap, auto-scroll
pub fn draw_char(c: char, fg_color: u32, bg_color: u32) {
    unsafe {
        if PAGER_SUPPRESS && !PAGER_IN_HOOK { return; }
        if let Some(fb) = FRAMEBUFFER {
            match c {
                '\n' => newline(&fb),
                '\r' => {
                    CURSOR_X = 0;
                }
                '\t' => {
                    let col = CURSOR_X / cell_w();
                    let next = (col / TAB_WIDTH + 1) * TAB_WIDTH;
                    let cols = fb.width / cell_w();
                    if next >= cols {
                        newline(&fb);
                    } else {
                        for _ in col..next {
                            draw_char(' ', fg_color, bg_color);
                        }
                    }
                }
                _ => {
                    // Wrap if at right edge
                    let (cw, chh) = (cell_w(), cell_h());
                    if CURSOR_X + cw > fb.width {
                        newline(&fb);
                        if PAGER_SUPPRESS && !PAGER_IN_HOOK { return; }
                    }
                    // Scroll if at bottom
                    if CURSOR_Y + chh > fb.height {
                        scroll_up();
                        CURSOR_Y = last_row_y(&fb);
                    }
                    draw_char_at(CURSOR_X, CURSOR_Y, c, fg_color, bg_color);
                    shadow_put(CURSOR_X / cw, CURSOR_Y / chh, c, fg_color, bg_color);
                    CURSOR_X += cw;
                }
            }
        }
    }
}

/// Draw string at current cursor position
pub fn draw_string(s: &str, fg_color: u32, bg_color: u32) {
    for c in s.chars() {
        draw_char(c, fg_color, bg_color);
    }
}

/// Draw string starting at specific pixel position
pub fn draw_string_at(x: u64, y: u64, s: &str, fg_color: u32, bg_color: u32) {
    unsafe {
        CURSOR_X = x;
        CURSOR_Y = y;
    }
    draw_string(s, fg_color, bg_color);
}

/// Fill from the cursor to the end of the current text line with `bg`.
/// The cursor does not move.
pub fn clear_to_eol(bg_color: u32) {
    unsafe {
        if let Some(fb) = FRAMEBUFFER {
            if CURSOR_X < fb.width {
                fill_rect(CURSOR_X, CURSOR_Y, fb.width - CURSOR_X, cell_h(), bg_color);
                let (cw, chh) = (cell_w(), cell_h());
                let (row, mut col) = (CURSOR_Y / chh, (CURSOR_X + cw - 1) / cw);
                while col < SH_COLS {
                    shadow_put(col, row, ' ', 0x00FFFFFF, bg_color);
                    col += 1;
                }
            }
        }
    }
}

/// Top of the last whole text row. Rows lie on multiples of `cell_h()`; what is left below
/// the last one stays empty.
unsafe fn last_row_y(fb: &Framebuffer) -> u64 {
    (fb.height / cell_h()).saturating_sub(1) * cell_h()
}

/// Draw the cells `from..to` of text row `row` from the shadow, one pixel line after the
/// other: neighbouring pixels in one go are what write-combining memory is fast at.
unsafe fn draw_shadow_span(fb: &Framebuffer, row: u64, from: u64, to: u64) {
    let (s, cw, chh) = (SCALE, cell_w(), cell_h());
    let to = to.min(fb.width / cw);
    if from >= to || (row + 1) * chh > fb.height { return; }
    let cells = &SHADOW[(row * SH_COLS + from) as usize..(row * SH_COLS + to) as usize];
    for line in 0..CHAR_HEIGHT {
        for sy in 0..s {
            let y = row * chh + line * s + sy;
            let mut p = fb.address.add((y * (fb.pitch / 4) + from * cw) as usize);
            for cell in cells {
                let bits = if cell.ch == ' ' || cell.ch == UNKNOWN { 0 }
                    else { font::get_char_bitmap(cell.ch).map_or(0, |b| b[line as usize]) };
                let (fg, bg) = (to_native(cell.fg), to_native(cell.bg));
                for col in 0..CHAR_WIDTH {
                    let px = if bits & (0x80 >> col) != 0 { fg } else { bg };
                    for _ in 0..s {
                        ptr::write_volatile(p, px);
                        p = p.add(1);
                    }
                }
            }
        }
    }
}

/// Scroll with the text shadow: every row is redrawn where it differs from the row below it.
/// The framebuffer is not read, which takes hundreds of times longer than writing it.
unsafe fn scroll_by_shadow(fb: &Framebuffer) {
    let same = |a: &Cell, b: &Cell| a.ch == b.ch && a.bg == b.bg && (a.fg == b.fg || a.ch == ' ') && a.ch != UNKNOWN;
    let blank = Cell { ch: ' ', fg: 0x00FFFFFF, bg: 0 };
    let (cols, chh) = (SH_COLS as usize, cell_h());
    for r in 0..SH_ROWS as usize {
        let mut span: Option<(usize, usize)> = None;
        let mut unknown = false;
        for c in 0..cols {
            let i = r * cols + c;
            let new = if i + cols < SHADOW.len() { SHADOW[i + cols] } else { blank };
            unknown |= new.ch == UNKNOWN;
            if !same(&new, &SHADOW[i]) { span = Some((span.map_or(c, |s| s.0), c + 1)); }
            SHADOW[i] = new;
        }
        if screen_held() { continue; }
        if unknown {
            // Text from before the shadow existed: only its pixels are known.
            let ppr = fb.pitch / 4;
            let to = fb.address.add((r as u64 * chh * ppr) as usize);
            ptr::copy_nonoverlapping(to.add((chh * ppr) as usize), to, (chh * ppr) as usize);
        } else if let Some((a, b)) = span {
            draw_shadow_span(fb, r as u64, a as u64, b as u64);
        }
    }
}

/// Scroll screen content up by one text row (`cell_h()` pixels).
fn scroll_up() {
    unsafe {
        if let Some(fb) = FRAMEBUFFER {
            let pixels_per_row = fb.pitch / 4;
            let chh = cell_h();

            if SHADOW_ON {
                scroll_by_shadow(&fb);
                SCROLLS = SCROLLS.wrapping_add(1);
                return;
            }
            // Before the heap there is no shadow: one overlapping move of everything below
            // the first text row.
            if screen_held() {
                SCROLLS = SCROLLS.wrapping_add(1);
                return;
            }
            let src = fb.address.add((chh * pixels_per_row) as usize);
            let count = ((fb.height - chh) * pixels_per_row) as usize;
            ptr::copy(src, fb.address, count);

            // Clear the bottom text row
            let clear_start = last_row_y(&fb);
            for y in clear_start..fb.height {
                let row_base = fb.address.add((y * pixels_per_row) as usize);
                for x in 0..fb.width {
                    ptr::write_volatile(row_base.add(x as usize), 0x00000000);
                }
            }
            SCROLLS = SCROLLS.wrapping_add(1);
        }
    }
}

/// How many times the screen has scrolled since boot.
pub fn scroll_count() -> u64 {
    unsafe { SCROLLS }
}

/// Get current cursor position in pixels
pub fn cursor_pos() -> (u64, u64) {
    unsafe { (CURSOR_X, CURSOR_Y) }
}

/// Set cursor position in pixels
pub fn set_cursor_pos(x: u64, y: u64) {
    unsafe {
        CURSOR_X = x;
        CURSOR_Y = y;
    }
}

// ─── Pager ──────────────────────────────────────────────────────────────────

/// Start paging text output. After every (rows - 1) lines `hook` is called
/// with the cursor at the start of the bottom line; it should show a prompt,
/// wait for a key, erase the prompt and return `false` to discard the rest of
/// the output (e.g. the user pressed `q`) or `true` to show another screen.
pub fn pager_begin(hook: fn() -> bool) {
    unsafe {
        PAGER_HOOK = Some(hook);
        PAGER_LINES = 0;
        PAGER_SUPPRESS = false;
    }
}

/// Stop paging and resume normal output.
pub fn pager_end() {
    unsafe {
        PAGER_HOOK = None;
        PAGER_LINES = 0;
        PAGER_SUPPRESS = false;
    }
}

/// True while the pager is discarding output after the user quit it.
pub fn pager_suppressed() -> bool {
    unsafe { PAGER_SUPPRESS }
}

/// Get framebuffer info (dimensions, address, etc.)
pub fn info() -> Option<Framebuffer> {
    unsafe { FRAMEBUFFER }
}

/// Get screen dimensions in character cells
pub fn screen_cols() -> u64 {
    unsafe {
        if let Some(fb) = FRAMEBUFFER {
            fb.width / cell_w()
        } else {
            80
        }
    }
}

pub fn screen_rows() -> u64 {
    unsafe {
        if let Some(fb) = FRAMEBUFFER {
            fb.height / cell_h()
        } else {
            25
        }
    }
}


// ─── Text shadow ────────────────────────────────────────────────────────────

unsafe fn shadow_alloc(cols: u64, rows: u64) {
    let blank = Cell { ch: ' ', fg: 0x00FFFFFF, bg: CLEAR_BG };
    SHADOW = alloc::vec![blank; (cols * rows) as usize];
    SH_COLS = cols;
    SH_ROWS = rows;
}

/// Start recording drawn text so the console can be redrawn after a mode
/// change and scrolled without reading the framebuffer. Call once the heap is up.
pub fn shadow_enable() {
    unsafe {
        if SHADOW_ON { return; }
        if let Some(fb) = FRAMEBUFFER {
            shadow_alloc((fb.width / cell_w()).max(1), (fb.height / cell_h()).max(1));
            // What was drawn before is on the screen but not in the shadow.
            let seen = if CURSOR_X == 0 && CURSOR_Y == 0 { 0 } else { (CURSOR_Y / cell_h() + 1).min(SH_ROWS) };
            for c in SHADOW[..(seen * SH_COLS) as usize].iter_mut() { c.ch = UNKNOWN; }
            SHADOW_ON = true;
        }
    }
}

#[inline]
unsafe fn shadow_put(col: u64, row: u64, ch: char, fg: u32, bg: u32) {
    if SHADOW_ON && col < SH_COLS && row < SH_ROWS {
        SHADOW[(row * SH_COLS + col) as usize] = Cell { ch, fg, bg };
    }
}

unsafe fn shadow_clear() {
    if SHADOW_ON {
        let blank = Cell { ch: ' ', fg: 0x00FFFFFF, bg: CLEAR_BG };
        for c in SHADOW.iter_mut() { *c = blank; }
    }
}

/// Redraw the whole screen from the text shadow (console only), top to bottom, every pixel
/// once: the screen does not flash empty in between.
pub fn repaint() {
    unsafe {
        if let Some(fb) = FRAMEBUFFER {
            if screen_held() { return; }
            if !SHADOW_ON { return fill_rect(0, 0, fb.width, fb.height, CLEAR_BG); }
            for r in 0..SH_ROWS { draw_shadow_span(&fb, r, 0, SH_COLS); }
            let (w, h) = (SH_COLS * cell_w(), SH_ROWS * cell_h());
            if w < fb.width { fill_rect(w, 0, fb.width - w, fb.height, CLEAR_BG); }
            if h < fb.height { fill_rect(0, h, fb.width, fb.height - h, CLEAR_BG); }
        }
    }
}

// ─── Mode change / scale ────────────────────────────────────────────────────

/// Switch the framebuffer to a new geometry (address and pitch may change).
/// Recomputes the font scale (unless forced), the text grid, the cursor and
/// the text shadow; with `paint` the console is redrawn from the shadow.
pub unsafe fn reconfigure(address: *mut u32, width: u64, height: u64, pitch: u64, paint: bool) {
    let (ocw, och) = (cell_w(), cell_h());
    let (ocols, orows) = (SH_COLS, SH_ROWS);
    let cur_col = CURSOR_X / ocw;
    let cur_row = CURSOR_Y / och;
    redirect(address, width, height, pitch);
    SCALE = if SCALE_FORCED { SCALE_REQ } else if width >= AUTO_SCALE2_WIDTH { 2 } else { 1 };
    let (cw, chh) = (cell_w(), cell_h());
    let (ncols, nrows) = ((width / cw).max(1), (height / chh).max(1));
    let shift = if cur_row >= nrows { cur_row - nrows + 1 } else { 0 };
    if SHADOW_ON {
        let old = core::mem::take(&mut SHADOW);
        shadow_alloc(ncols, nrows);
        for r in 0..nrows {
            let or = r + shift;
            if or >= orows { break; }
            for c in 0..ncols.min(ocols) {
                SHADOW[(r * ncols + c) as usize] = old[(or * ocols + c) as usize];
            }
        }
    }
    let new_row = (cur_row - shift).min(nrows - 1);
    CURSOR_X = cur_col.min(ncols - 1) * cw;
    CURSOR_Y = new_row * chh;
    REMAP = (ocw, och, shift, ncols, nrows);
    PAGER_LINES = 0;
    if paint { repaint(); }
}

/// Set the font scale: 1, 2, ... or 0 for automatic (2 from 2560 px wide).
/// Redraws the console from the text shadow when `paint` is set.
pub fn set_scale(scale: u64, paint: bool) {
    unsafe {
        let Some(fb) = FRAMEBUFFER else { return };
        if scale == 0 { SCALE_FORCED = false; } else { SCALE_FORCED = true; SCALE_REQ = scale.min(4); }
        reconfigure(fb.address, fb.width, fb.height, fb.pitch, paint);
    }
}

/// True when the scale follows the screen width.
pub fn scale_is_auto() -> bool { unsafe { !SCALE_FORCED } }

/// Map a pixel position saved before the last `reconfigure` to the new grid.
pub fn remap_pos(x: u64, y: u64) -> (u64, u64) {
    unsafe {
        let (ocw, och, shift, ncols, nrows) = REMAP;
        if ncols == 0 { return (x, y); }
        let col = (x / ocw).min(ncols - 1);
        let row = (y / och).saturating_sub(shift).min(nrows - 1);
        (col * cell_w(), row * cell_h())
    }
}

/// Panic screen: its layout uses the 8x16 base cell.
pub fn reset_scale_for_panic() {
    unsafe { SCALE = 1; }
}
