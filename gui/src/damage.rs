// SPDX-License-Identifier: AGPL-3.0-only
//! Damage tracking: the set of rectangles that must be repainted.
//!
//! Rectangles that touch or overlap are merged only when doing so wastes little
//! area; past `max_rects` everything collapses into the bounding box.  This
//! keeps per-frame work proportional to what changed (a blinking caret, a
//! hovered button, a moving cursor), and the same rect list is what a client
//! will send to the compositor with each frame.

use alloc::vec::Vec;

use crate::geom::Rect;

#[derive(Clone, Debug)]
pub struct Damage {
    rects: Vec<Rect>,
    pub max_rects: usize,
}

impl Default for Damage {
    fn default() -> Self { Damage::new() }
}

impl Damage {
    pub fn new() -> Self { Damage { rects: Vec::new(), max_rects: 16 } }

    pub fn is_empty(&self) -> bool { self.rects.is_empty() }
    pub fn rects(&self) -> &[Rect] { &self.rects }

    pub fn bounds(&self) -> Rect {
        self.rects.iter().fold(Rect::default(), |a, r| a.union(r))
    }

    pub fn add(&mut self, r: Rect) {
        if r.is_empty() { return; }
        let mut r = r;
        // Merge with anything it overlaps or nearly touches, repeatedly.
        loop {
            let mut merged = false;
            let mut i = 0;
            while i < self.rects.len() {
                let o = self.rects[i];
                if o.contains_rect(&r) { return; }
                if o.outset(1).intersects(&r) {
                    let u = o.union(&r);
                    let repaint_pixels = o.area() + r.area();
                    let covered = repaint_pixels - o.intersect(&r).area();
                    // Overlap alone is not enough: two thin crossing strips can
                    // otherwise invalidate almost the whole screen.
                    if u.area() - covered <= repaint_pixels / 4 {
                        r = u;
                        self.rects.swap_remove(i);
                        merged = true;
                        continue;
                    }
                }
                i += 1;
            }
            if !merged { break; }
        }
        self.rects.push(r);
        if self.rects.len() > self.max_rects {
            let b = self.bounds();
            self.rects.clear();
            self.rects.push(b);
        }
    }

    pub fn add_all(&mut self, rs: &[Rect]) {
        for r in rs { self.add(*r); }
    }

    /// Clip every rect to `bounds`.
    pub fn clip(&mut self, bounds: Rect) {
        for r in self.rects.iter_mut() { *r = r.intersect(&bounds); }
        self.rects.retain(|r| !r.is_empty());
    }

    pub fn take(&mut self) -> Vec<Rect> { core::mem::take(&mut self.rects) }
    pub fn clear(&mut self) { self.rects.clear(); }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_sparse_crossing_strips_separate() {
        let horizontal = Rect::new(0, 539, 1920, 1);
        let vertical = Rect::new(959, 0, 1, 1080);
        let mut d = Damage::new();
        d.add(horizontal);
        d.add(vertical);
        assert!(d.rects().iter().any(|r| r.contains_rect(&horizontal)));
        assert!(d.rects().iter().any(|r| r.contains_rect(&vertical)));
        let pixels: i64 = d.rects().iter().map(Rect::area).sum();
        assert_eq!(pixels, 3000, "avoid repainting otherwise clean screen pixels");
    }

    #[test]
    fn clipped_recomposition_matches_full_translucent_composite() {
        use crate::{canvas::Canvas, color::Color, surface::Surface};

        let screen = Rect::from_size(64, 48);
        let horizontal = Rect::new(0, 23, 64, 1);
        let vertical = Rect::new(31, 0, 1, 48);
        let background = Color::WHITE.premul();
        let compose = |surface: &mut Surface, rect: Rect| {
            let mut canvas = Canvas::new(surface.view_mut());
            canvas.set_clip(rect);
            // Desktop::compose repaints the backdrop before blending windows.
            canvas.clear_rect(rect, background);
            canvas.fill_rect(horizontal, Color::BLACK.fade(128));
            canvas.fill_rect(vertical, Color::BLACK.fade(192));
        };

        let mut partial = Surface::new_filled(screen.w, screen.h, background);
        let mut damage = Damage::new();
        damage.add_all(&[horizontal, vertical]);
        for rect in damage.rects() {
            compose(&mut partial, *rect);
        }

        let mut full = Surface::new_filled(screen.w, screen.h, background);
        compose(&mut full, screen);
        assert!(partial.data == full.data, "clipped regions must agree pixel for pixel");
    }

    #[test]
    fn still_bounds_the_number_of_separate_rects() {
        let rects = [Rect::new(0, 0, 3, 3), Rect::new(100, 100, 3, 3), Rect::new(200, 200, 3, 3)];
        let mut d = Damage::new();
        d.max_rects = 2;
        d.add_all(&rects);
        assert_eq!(d.rects(), &[Rect::new(0, 0, 203, 203)]);
    }

    #[test]
    fn merges_overlaps() {
        let mut d = Damage::new();
        d.add(Rect::new(0, 0, 10, 10));
        d.add(Rect::new(5, 5, 10, 10));
        assert_eq!(d.rects().len(), 1);
        assert_eq!(d.rects()[0], Rect::new(0, 0, 15, 15));
        d.add(Rect::new(100, 100, 4, 4));
        assert_eq!(d.rects().len(), 2);
        d.add(Rect::new(1, 1, 2, 2));
        assert_eq!(d.rects().len(), 2);
    }
}
