// SPDX-License-Identifier: AGPL-3.0-only
//! Content of a `Widget::Page`: a display list that an application builds
//! (a web page, a formatted document) and the widget paints, scrolls and
//! hit-tests.  Positions are in content coordinates (origin at the top left of
//! the page, y grows down); the widget applies the scroll offset.

use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;

use crate::canvas::Canvas;
use crate::color::Color;
use crate::event::CursorShape;
use crate::geom::Rect;
use crate::text::{FontId, TextEngine};

/// One run of text on one line.
#[derive(Clone, Debug)]
pub struct PageRun {
    pub x: i32,
    pub y: i32,
    pub text: String,
    pub font: FontId,
    pub size: u16,
    pub color: Color,
    pub underline: bool,
}

/// A filled and/or outlined rectangle (backgrounds, rules, input fields, find marks).
#[derive(Clone, Copy, Debug)]
pub struct PageBox {
    pub rect: Rect,
    pub fill: Option<Color>,
    pub stroke: Option<Color>,
    pub radius: i32,
}

/// A bitmap (premultiplied 0xAARRGGBB, `w * h` pixels) shown scaled into `rect`.
#[derive(Clone, Debug)]
pub struct PageImage {
    pub rect: Rect,
    pub w: i32,
    pub h: i32,
    pub pixels: Rc<Vec<u32>>,
}

/// A clickable region. A click becomes `Action::Activated(page, id)`.
#[derive(Clone, Copy, Debug)]
pub struct PageHit {
    pub rect: Rect,
    pub id: u32,
    pub cursor: CursorShape,
}

#[derive(Clone, Debug, Default)]
pub struct PageContent {
    pub boxes: Vec<PageBox>,
    pub runs: Vec<PageRun>,
    pub images: Vec<PageImage>,
    pub hits: Vec<PageHit>,
    /// Total height of the content in pixels.
    pub height: i32,
}

impl PageContent {
    pub fn new() -> PageContent { PageContent::default() }

    /// Index of the topmost hit region at content point (x, y).
    pub fn hit_at(&self, x: i32, y: i32) -> Option<usize> {
        self.hits.iter().rposition(|h| h.rect.contains(x, y))
    }
}

/// Paint `content` into `view` (canvas coordinates), shifted up by `scroll`.
pub fn paint(c: &mut Canvas, text: &mut TextEngine, content: &PageContent, view: Rect, scroll: i32, hover: Option<usize>, wash: Color) {
    let saved = c.save();
    c.clip_to(view);
    let (ox, oy) = (view.x, view.y - scroll);
    let (top, bottom) = (scroll - 40, scroll + view.h + 40);
    for b in &content.boxes {
        if b.rect.bottom() < top || b.rect.y > bottom { continue; }
        let r = Rect::new(b.rect.x + ox, b.rect.y + oy, b.rect.w, b.rect.h);
        if let Some(f) = b.fill {
            if b.radius > 0 { c.fill_round_rect(r, b.radius, f); } else { c.fill_rect(r, f); }
        }
        if let Some(s) = b.stroke {
            if b.radius > 0 { c.stroke_round_rect(r, b.radius, 1, s); } else { c.stroke_rect(r, 1, s); }
        }
    }
    for im in &content.images {
        if im.rect.bottom() < top || im.rect.y > bottom || im.w <= 0 || im.h <= 0 { continue; }
        let dst = Rect::new(im.rect.x + ox, im.rect.y + oy, im.rect.w, im.rect.h);
        let px = crate::surface::Pixels { data: &im.pixels, width: im.w, height: im.h, stride: im.w as usize };
        let filter = if im.rect.w == im.w && im.rect.h == im.h { crate::canvas::Filter::Nearest } else { crate::canvas::Filter::Bilinear };
        c.blit_scaled(&px, px.rect(), dst, filter);
    }
    if let Some(h) = hover.and_then(|i| content.hits.get(i)) {
        if h.cursor == CursorShape::Hand {
            c.fill_round_rect(Rect::new(h.rect.x + ox - 1, h.rect.y + oy - 1, h.rect.w + 2, h.rect.h + 2), 3, wash);
        }
    }
    for r in &content.runs {
        let lm = text.metrics(r.font, r.size);
        if r.y + lm.height < top || r.y > bottom { continue; }
        let w = text.draw(c, r.x + ox, r.y + oy, r.font, r.size, r.color, &r.text);
        if r.underline {
            c.fill_rect(Rect::new(r.x + ox, r.y + oy + lm.ascent + 2, w, 1), r.color);
        }
    }
    c.restore(saved);
    // Scroll thumb.
    let max = (content.height - view.h).max(0);
    if max > 0 {
        let th = (view.h * view.h / content.height.max(1)).max(24).min(view.h);
        let ty = view.y + (view.h - th) * scroll.clamp(0, max) / max;
        c.fill_round_rect(Rect::new(view.right() - 8, ty, 5, th), 2, Color::white_a(60));
    }
}
