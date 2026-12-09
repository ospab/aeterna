// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Backgrounds of the desk.
//!
//! A picture background is computed once as a tile of the size of the screen whose edges fit
//! together in both directions. Painting copies rows out of it, shifted by a fraction of the
//! camera position: the background has no end, like the desk, and lies behind the windows.

use alloc::vec::Vec;

use crate::color::Color;
use crate::geom::Rect;
use crate::math::{clamp01, floor};
use crate::surface::Surface;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Background {
    Waves,
    Clouds,
    Contours,
    Grid,
    Plain,
}

impl Background {
    pub const ALL: [Background; 5] = [Background::Waves, Background::Clouds, Background::Contours, Background::Grid, Background::Plain];

    pub fn id(self) -> &'static str {
        match self {
            Background::Waves => "waves",
            Background::Clouds => "clouds",
            Background::Contours => "contours",
            Background::Grid => "grid",
            Background::Plain => "plain",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Background::Waves => "Waves",
            Background::Clouds => "Clouds",
            Background::Contours => "Contours",
            Background::Grid => "Grid",
            Background::Plain => "One colour",
        }
    }
}

const TAU: f32 = core::f32::consts::TAU;

/// The background moves this much slower than the windows.
const DEPTH: f32 = 0.3;

pub struct Backdrop {
    w: i32,
    h: i32,
    px: Vec<u32>,
}

type Rgb = [f32; 3];

fn rgb(c: Color) -> Rgb { [c.r() as f32, c.g() as f32, c.b() as f32] }
fn mix(a: Rgb, b: Rgb, t: f32) -> Rgb { [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t] }
fn smooth(t: f32) -> f32 { let t = clamp01(t); t * t * (3.0 - 2.0 * t) }

/// Colour at `t` 0..1 on the way through `ramp`.
fn ramp_at(ramp: &[Rgb; 4], t: f32) -> Rgb {
    let t = clamp01(t) * 3.0;
    let i = (t as usize).min(2);
    mix(ramp[i], ramp[i + 1], smooth(t - i as f32))
}

/// Round to 8 bits with a little noise, so that slow gradients show no steps.
fn pack(c: Rgb, x: i32, y: i32) -> u32 {
    let n = (x as u32).wrapping_mul(0x9E37_79B1) ^ (y as u32).wrapping_mul(0x85EB_CA77);
    let n = (n ^ n >> 15).wrapping_mul(0x2C1B_3C6D);
    let d = (n >> 24) as f32 / 256.0;
    let f = |v: f32| ((v + d) as i32).clamp(0, 255) as u32;
    0xFF00_0000 | f(c[0]) << 16 | f(c[1]) << 8 | f(c[2])
}

impl Backdrop {
    /// Compute the tile, or `None` for a background that is drawn directly.
    /// `ramp` goes from the darkest to the lightest colour.
    pub fn new(kind: Background, w: i32, h: i32, ramp: &[Color; 4]) -> Option<Backdrop> {
        if w <= 0 || h <= 0 { return None; }
        let r = [rgb(ramp[0]), rgb(ramp[1]), rgb(ramp[2]), rgb(ramp[3])];
        let px = match kind {
            Background::Waves => waves(w, h, &r),
            Background::Clouds => clouds(w, h, &r),
            Background::Contours => contours(w, h, &r),
            Background::Grid | Background::Plain => return None,
        };
        Some(Backdrop { w, h, px })
    }

    /// Copy the part under `r`. `cx`, `cy` is the camera position on the desk.
    pub fn paint(&self, dst: &mut Surface, r: Rect, cx: f32, cy: f32) {
        let r = r.intersect(&Rect::from_size(dst.width, dst.height));
        if r.is_empty() { return; }
        let (ox, oy) = (floor(cx * DEPTH) as i32, floor(cy * DEPTH) as i32);
        for y in r.y..r.bottom() {
            let row = ((y + oy).rem_euclid(self.h) * self.w) as usize;
            let src = &self.px[row..row + self.w as usize];
            let mut x = r.x;
            while x < r.right() {
                let sx = (x + ox).rem_euclid(self.w);
                let n = (self.w - sx).min(r.right() - x) as usize;
                let at = y as usize * dst.stride + x as usize;
                dst.data[at..at + n].copy_from_slice(&src[sx as usize..sx as usize + n]);
                x += n as i32;
            }
        }
    }
}

/// Folds that cross the screen at a slant, each with light on its edge and the shadow of the
/// one before it.
fn waves(w: i32, h: i32, ramp: &[Rgb; 4]) -> Vec<u32> {
    const FOLDS: usize = 7;
    let (fw, fh) = (w as f32, h as f32);
    let gap = fh / FOLDS as f32;
    let mut px = Vec::with_capacity((w * h) as usize);
    // Position of a fold in the ramp: up and down once over all folds, so the last meets the first.
    let level = |k: usize| { let t = k as f32 / FOLDS as f32; 1.0 - (2.0 * t - 1.0).abs() };
    // For every column the height of the edges, and how the light falls along the folds.
    let columns: Vec<([f32; FOLDS], f32)> = (0..w).map(|x| {
        let t = x as f32 / fw * TAU;
        let mut edge = [0.0f32; FOLDS];
        for (k, e) in edge.iter_mut().enumerate() {
            let p = k as f32 / FOLDS as f32 * TAU;
            let bend = 0.088 * libm::sinf(t + p + 0.6) + 0.030 * libm::sinf(2.0 * t + 2.0 * p + 2.1) + 0.012 * libm::sinf(3.0 * t - p);
            // The slant is one full height per width: the tile still closes.
            *e = k as f32 * gap + fh * bend - fh * x as f32 / fw;
        }
        (edge, 0.5 + 0.5 * libm::sinf(t + 1.1))
    }).collect();
    for y in 0..h {
        for (x, (edge, sheen)) in columns.iter().enumerate() {
            // The fold with the nearest edge above this pixel.
            let (mut best, mut dist) = (0, f32::MAX);
            for (k, e) in edge.iter().enumerate() {
                let d = y as f32 - e;
                let d = d - floor(d / fh) * fh;
                if d < dist { dist = d; best = k; }
            }
            let next = edge[(best + 1) % FOLDS] - edge[best];
            let width = next - floor(next / fh) * fh;
            let body = |k: usize, d: f32, width: f32| {
                let v = clamp01(d / width.max(1.0));
                let base = level(k);
                // Lit at the edge, deeper further in, then the shadow under the next fold.
                let light = (1.0 - v) * (0.14 + 0.16 * sheen) - 0.10 * v;
                let c = ramp_at(ramp, base * 0.82 + 0.06 + light);
                let shade = 0.30 * smooth((v - 0.55) / 0.45);
                mix(c, ramp[0], shade)
            };
            let mut c = body(best, dist, width);
            if dist < 1.0 {
                // Smooth edge against the fold above.
                let up = (best + FOLDS - 1) % FOLDS;
                let d = edge[best] - edge[up];
                let uw = d - floor(d / fh) * fh;
                c = mix(body(up, uw, uw), c, dist);
            }
            px.push(pack(c, x as i32, y));
        }
    }
    px
}

/// A smooth field over the tile, about -1..1, that closes at the edges. Computed on every
/// `STEP`-th point.
const STEP: i32 = 8;

struct Field {
    cols: i32,
    rows: i32,
    v: Vec<f32>,
}

impl Field {
    /// `terms`: waves across, waves down, phase, weight, and how much the first field bends it.
    fn new(w: i32, h: i32, terms: &[(i32, i32, f32, f32, f32)]) -> Field {
        let (cols, rows) = ((w + STEP - 1) / STEP, (h + STEP - 1) / STEP);
        let mut v = Vec::with_capacity((cols * rows) as usize);
        for j in 0..rows {
            let y = j as f32 / rows as f32 * TAU;
            for i in 0..cols {
                let x = i as f32 / cols as f32 * TAU;
                let bend = libm::sinf(x + 2.0 * y + 0.7) + libm::sinf(y - x + 4.0);
                v.push(terms.iter().map(|&(a, b, p, k, q)| k * libm::sinf(a as f32 * x + b as f32 * y + p + q * bend)).sum());
            }
        }
        Field { cols, rows, v }
    }

    /// Value between the points. `gx`, `gy` in steps.
    fn at(&self, gx: f32, gy: f32) -> f32 {
        let (i, j) = (gx as i32, gy as i32);
        let (u, v) = (gx - i as f32, gy - j as f32);
        let p = |i: i32, j: i32| self.v[((j % self.rows) * self.cols + i % self.cols) as usize];
        let a = p(i, j) + (p(i + 1, j) - p(i, j)) * u;
        let b = p(i, j + 1) + (p(i + 1, j + 1) - p(i, j + 1)) * u;
        a + (b - a) * v
    }

    /// Steps per pixel: the last step is cut short so that the tile closes exactly.
    fn scale(&self, w: i32, h: i32) -> (f32, f32) { (self.cols as f32 / w as f32, self.rows as f32 / h as f32) }
}

/// Large soft areas of colour.
fn clouds(w: i32, h: i32, ramp: &[Rgb; 4]) -> Vec<u32> {
    let f = Field::new(w, h, &[(1, 0, 0.4, 0.45, 0.6), (0, 1, 2.0, 0.40, 0.7), (1, -1, 4.4, 0.30, 0.4), (2, 1, 1.2, 0.14, 0.5)]);
    let (kx, ky) = f.scale(w, h);
    let mut px = Vec::with_capacity((w * h) as usize);
    for y in 0..h {
        for x in 0..w { px.push(pack(ramp_at(ramp, 0.44 + 0.46 * f.at(x as f32 * kx, y as f32 * ky)), x, y)); }
    }
    px
}

/// Thin lines of equal height, like on a map.
fn contours(w: i32, h: i32, ramp: &[Rgb; 4]) -> Vec<u32> {
    const LEVELS: f32 = 9.0;
    let f = Field::new(w, h, &[(1, 1, 0.2, 0.50, 0.5), (2, -1, 1.9, 0.34, 0.5), (1, 2, 4.0, 0.30, 0.3), (3, 1, 2.8, 0.12, 0.6)]);
    let (kx, ky) = f.scale(w, h);
    let (ground, line) = (mix(ramp[0], ramp[1], 0.55), mix(ramp[1], ramp[2], 0.75));
    let mut px = Vec::with_capacity((w * h) as usize);
    for y in 0..h {
        for x in 0..w {
            let (gx, gy) = (x as f32 * kx, y as f32 * ky);
            let v = f.at(gx, gy);
            let (dx, dy) = ((f.at(gx + kx, gy) - v) * LEVELS, (f.at(gx, gy + ky) - v) * LEVELS);
            let l = v * LEVELS;
            let n = floor(l + 0.5);
            // Distance to the line in pixels; every third line is a little stronger.
            let d = (l - n).abs() / crate::math::sqrt(dx * dx + dy * dy).max(0.002);
            let strong = (n as i32).rem_euclid(3) == 0;
            let c = mix(ground, ramp[1], 0.25 + 0.25 * v);
            px.push(pack(mix(c, line, clamp01(1.4 - d) * if strong { 0.75 } else { 0.35 }), x, y));
        }
    }
    px
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The tile has no visible seam: the step over the edge is as small as the steps inside.
    #[test]
    fn tiles_close() {
        let ramp = [Color::hex(0x102030), Color::hex(0x305070), Color::hex(0x80A0C0), Color::hex(0xE0F0FF)];
        for kind in [Background::Waves, Background::Clouds, Background::Contours] {
            let (w, h) = (400, 250);
            let b = Backdrop::new(kind, w, h, &ramp).unwrap();
            let p = |x: i32, y: i32| b.px[(y * w + x) as usize];
            let diff = |a: u32, b: u32| (0..3).map(|i| ((a >> (8 * i) & 255) as i32 - (b >> (8 * i) & 255) as i32).abs() as i64).sum::<i64>();
            let across = |x0: i32, x1: i32| (0..h).map(|y| diff(p(x0, y), p(x1, y))).sum::<i64>();
            let down = |y0: i32, y1: i32| (0..w).map(|x| diff(p(x, y0), p(x, y1))).sum::<i64>();
            let inside_x = (1..w).map(|x| across(x - 1, x)).max().unwrap();
            let inside_y = (1..h).map(|y| down(y - 1, y)).max().unwrap();
            assert!(across(w - 1, 0) <= inside_x * 5 / 4, "{kind:?} across");
            assert!(down(h - 1, 0) <= inside_y * 5 / 4, "{kind:?} down");
        }
    }
}
