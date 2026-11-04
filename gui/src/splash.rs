// SPDX-License-Identifier: AGPL-3.0-only
//! Monolithic 3D Æterna Loading & Splash Screen.
//!
//! A true monolithic 3D sculpture of the capital **Æ** monogram:
//! - Exact typographic anatomy: slanted left leg, triangular counter, open arch,
//!   solid central spine, and three horizontal arms of E.
//! - Continuous water-tight 3D mesh with flat-shaded titanium facets and depth sorting.
//! - Razor-sharp outer perimeter edge highlights without internal seam clutter.
//! - Pure Scandinavian / monolithic minimalism.

use alloc::vec::Vec;

use crate::blend;
use crate::canvas::Canvas;
use crate::color::Color;
use crate::fonts::default_text_engine;
use crate::math;
use crate::surface::{PixelsMut, Surface};

/// 3D Vector with essential geometric operations.
#[derive(Clone, Copy, Debug)]
pub struct Vec3 {
    pub x: f32,
    pub y: f32,
    pub z: f32,
}

impl Vec3 {
    #[inline(always)]
    pub const fn new(x: f32, y: f32, z: f32) -> Self {
        Vec3 { x, y, z }
    }

    #[inline(always)]
    pub fn add(self, o: Vec3) -> Vec3 {
        Vec3::new(self.x + o.x, self.y + o.y, self.z + o.z)
    }

    #[inline(always)]
    pub fn sub(self, o: Vec3) -> Vec3 {
        Vec3::new(self.x - o.x, self.y - o.y, self.z - o.z)
    }

    #[inline(always)]
    pub fn scale(self, s: f32) -> Vec3 {
        Vec3::new(self.x * s, self.y * s, self.z * s)
    }

    #[inline(always)]
    pub fn dot(self, o: Vec3) -> f32 {
        self.x * o.x + self.y * o.y + self.z * o.z
    }

    #[inline(always)]
    pub fn cross(self, o: Vec3) -> Vec3 {
        Vec3::new(
            self.y * o.z - self.z * o.y,
            self.z * o.x - self.x * o.z,
            self.x * o.y - self.y * o.x,
        )
    }

    #[inline(always)]
    pub fn length(self) -> f32 {
        math::sqrt((self.dot(self)).max(1e-9))
    }

    #[inline(always)]
    pub fn normalize(self) -> Vec3 {
        let l = self.length();
        if l > 1e-6 { self.scale(1.0 / l) } else { Vec3::new(0.0, 1.0, 0.0) }
    }
}

/// A 3D quadrilateral face (4 vertices in counter-clockwise order).
#[derive(Clone, Copy, Debug)]
pub struct Quad3D {
    pub v: [Vec3; 4],
}

impl Quad3D {
    pub const fn new(v0: Vec3, v1: Vec3, v2: Vec3, v3: Vec3) -> Self {
        Quad3D { v: [v0, v1, v2, v3] }
    }

    /// Compute outward normal from cross product (v1 - v0) x (v3 - v0).
    pub fn normal(&self) -> Vec3 {
        let e1 = self.v[1].sub(self.v[0]);
        let e2 = self.v[3].sub(self.v[0]);
        e1.cross(e2).normalize()
    }
}

/// A line segment in 3D for perimeter edge highlighting.
#[derive(Clone, Copy, Debug)]
pub struct Edge3D {
    pub v0: Vec3,
    pub v1: Vec3,
}

/// Solid 3D monolithic mesh of the **Æ** monogram.
pub struct AeternaMonolithMesh {
    pub faces: Vec<Quad3D>,
    pub perimeter_edges: Vec<Edge3D>,
}

impl AeternaMonolithMesh {
    pub fn new() -> Self {
        let z_th = 0.15; // Half-depth (total thickness 0.30)
        let mut faces = Vec::with_capacity(40);
        let mut perimeter_edges = Vec::with_capacity(60);

        // ── 1. Front Face Seamless Quads (9 seamless quads) ──────────────────
        let front_quads = [
            // Spine: x: 0.00..0.20, y: -0.80..0.80
            [(0.00, -0.80), (0.20, -0.80), (0.20, 0.80), (0.00, 0.80)],
            // Top arm of E: x: 0.20..0.70, y: 0.60..0.80
            [(0.20, 0.60), (0.70, 0.60), (0.70, 0.80), (0.20, 0.80)],
            // Middle arm of E: x: 0.20..0.60, y: -0.10..0.10
            [(0.20, -0.10), (0.60, -0.10), (0.60, 0.10), (0.20, 0.10)],
            // Bottom arm of E: x: 0.20..0.70, y: -0.80..-0.60
            [(0.20, -0.80), (0.70, -0.80), (0.70, -0.60), (0.20, -0.60)],
            // Crossbar of A: x: -0.29..0.00, y: -0.10..0.10
            [(-0.29, -0.10), (0.00, -0.10), (0.00, 0.10), (-0.21, 0.10)],
            // Apex of A: x: -0.275..0.00, y: 0.60..0.80
            [(-0.275, 0.60), (0.00, 0.60), (0.00, 0.80), (-0.20, 0.80)],
            // Left leg upper (between crossbar and apex): y: 0.10..0.60
            [(-0.46, 0.10), (-0.21, 0.10), (0.00, 0.60), (-0.275, 0.60)],
            // Left leg middle (beside crossbar): y: -0.10..0.10
            [(-0.54, -0.10), (-0.29, -0.10), (-0.21, 0.10), (-0.46, 0.10)],
            // Left leg lower (below crossbar to bottom foot): y: -0.80..-0.10
            [(-0.80, -0.80), (-0.55, -0.80), (-0.29, -0.10), (-0.54, -0.10)],
        ];

        for q in &front_quads {
            // Front face (CCW viewed from +Z)
            faces.push(Quad3D::new(
                Vec3::new(q[0].0, q[0].1, z_th),
                Vec3::new(q[1].0, q[1].1, z_th),
                Vec3::new(q[2].0, q[2].1, z_th),
                Vec3::new(q[3].0, q[3].1, z_th),
            ));
            // Back face (CCW viewed from -Z)
            faces.push(Quad3D::new(
                Vec3::new(q[1].0, q[1].1, -z_th),
                Vec3::new(q[0].0, q[0].1, -z_th),
                Vec3::new(q[3].0, q[3].1, -z_th),
                Vec3::new(q[2].0, q[2].1, -z_th),
            ));
        }

        // ── 2. Outer Perimeter (17 vertices, CCW order) ──────────────────────
        let outer_poly = [
            (-0.20, 0.80),  // 0: Apex top-left
            (-0.80, -0.80), // 1: Left foot outer
            (-0.55, -0.80), // 2: Left foot inner
            (-0.29, -0.10), // 3: Arch top-left
            (0.00, -0.10),  // 4: Arch top-right
            (0.00, -0.80),  // 5: Spine bottom-left
            (0.70, -0.80),  // 6: Bottom arm bottom-right
            (0.70, -0.60),  // 7: Bottom arm top-right
            (0.20, -0.60),  // 8: Lower slot inner corner
            (0.20, -0.10),  // 9: Middle arm bottom-left
            (0.60, -0.10),  // 10: Middle arm bottom-right
            (0.60, 0.10),   // 11: Middle arm top-right
            (0.20, 0.10),   // 12: Upper slot inner corner
            (0.20, 0.60),   // 13: Upper slot top inner corner
            (0.70, 0.60),   // 14: Top arm bottom-right
            (0.70, 0.80),   // 15: Top arm top-right
            (0.00, 0.80),   // 16: Spine top-left
        ];

        let n_out = outer_poly.len();
        for i in 0..n_out {
            let next = (i + 1) % n_out;
            let (x0, y0) = outer_poly[i];
            let (x1, y1) = outer_poly[next];

            let p0_front = Vec3::new(x0, y0, z_th);
            let p1_front = Vec3::new(x1, y1, z_th);
            let p1_back = Vec3::new(x1, y1, -z_th);
            let p0_back = Vec3::new(x0, y0, -z_th);

            // Side wall quad
            faces.push(Quad3D::new(p0_front, p1_front, p1_back, p0_back));

            // Perimeter edges for clean monolithic highlights
            perimeter_edges.push(Edge3D { v0: p0_front, v1: p1_front });
            perimeter_edges.push(Edge3D { v0: p0_back, v1: p1_back });
            perimeter_edges.push(Edge3D { v0: p0_front, v1: p0_back });
        }

        // ── 3. Inner Counter Hole of A (3 vertices) ──────────────────────────
        let hole_poly = [
            (0.00, 0.60),   // Hole apex
            (-0.21, 0.10),  // Hole bottom-left
            (0.00, 0.10),   // Hole bottom-right
        ];

        let n_hole = hole_poly.len();
        for i in 0..n_hole {
            let next = (i + 1) % n_hole;
            let (x0, y0) = hole_poly[i];
            let (x1, y1) = hole_poly[next];

            let p0_front = Vec3::new(x0, y0, z_th);
            let p1_front = Vec3::new(x1, y1, z_th);
            let p1_back = Vec3::new(x1, y1, -z_th);
            let p0_back = Vec3::new(x0, y0, -z_th);

            // Inner hole wall (normal facing into hole)
            faces.push(Quad3D::new(p1_front, p0_front, p0_back, p1_back));

            perimeter_edges.push(Edge3D { v0: p0_front, v1: p1_front });
            perimeter_edges.push(Edge3D { v0: p0_back, v1: p1_back });
        }

        AeternaMonolithMesh {
            faces,
            perimeter_edges,
        }
    }
}

/// Color theme for the monolithic sculpture.
#[derive(Clone, Copy, Debug)]
pub struct MonolithTheme {
    pub ambient: Color,
    pub diffuse_highlight: Color,
    pub specular: Color,
    pub edge: Color,
    pub aura: Color,
}

impl MonolithTheme {
    /// Dark Titanium / Obsidian minimalism.
    pub const fn titanium() -> Self {
        MonolithTheme {
            ambient: Color::rgb(14, 18, 26),
            diffuse_highlight: Color::rgb(64, 88, 120),
            specular: Color::rgb(220, 240, 255),
            edge: Color::rgba(56, 189, 248, 150), // Subtle electric cyan wire
            aura: Color::rgba(14, 116, 144, 28),  // Soft ambient halo
        }
    }
}

/// Fast scanline triangle rasterizer writing to [`PixelsMut`].
fn fill_triangle(
    px: &mut PixelsMut,
    mut p0: (f32, f32),
    mut p1: (f32, f32),
    mut p2: (f32, f32),
    color: Color,
) {
    if p0.1 > p1.1 { core::mem::swap(&mut p0, &mut p1); }
    if p1.1 > p2.1 { core::mem::swap(&mut p1, &mut p2); }
    if p0.1 > p1.1 { core::mem::swap(&mut p0, &mut p1); }

    let total_height = p2.1 - p0.1;
    if total_height <= 0.5 { return; }

    let p = color.premul();
    let min_y = (p0.1.max(0.0) as i32).max(0);
    let max_y = (p2.1.min(px.height as f32 - 1.0) as i32).min(px.height - 1);

    for y in min_y..=max_y {
        let y_f = y as f32 + 0.5;
        let second_half = y_f > p1.1 || (p1.1 - p0.1).abs() < 1e-4;
        let segment_height = if second_half { p2.1 - p1.1 } else { p1.1 - p0.1 };
        if segment_height.abs() < 1e-4 { continue; }

        let alpha = ((y_f - p0.1) / total_height).clamp(0.0, 1.0);
        let beta = if second_half {
            ((y_f - p1.1) / segment_height).clamp(0.0, 1.0)
        } else {
            ((y_f - p0.1) / segment_height).clamp(0.0, 1.0)
        };

        let ax = p0.0 + (p2.0 - p0.0) * alpha;
        let bx = if second_half { p1.0 + (p2.0 - p1.0) * beta } else { p0.0 + (p1.0 - p0.0) * beta };

        let (x_start, x_end) = if ax < bx { (ax, bx) } else { (bx, ax) };
        let min_x = (x_start.max(0.0) as i32).max(0);
        let max_x = (x_end.min(px.width as f32 - 1.0) as i32).min(px.width - 1);

        if min_x <= max_x {
            let row_offset = y as usize * px.stride;
            for x in min_x..=max_x {
                let idx = row_offset + x as usize;
                px.data[idx] = blend::over(px.data[idx], p);
            }
        }
    }
}

/// 3D Monolithic **Æ** sculpture renderer.
pub struct Aeterna3DLogo {
    pub mesh: AeternaMonolithMesh,
    pub theme: MonolithTheme,
    pub yaw: f32,   // Rotation around Y axis (radians)
    pub pitch: f32, // Tilt around X axis (radians)
    pub speed: f32, // Rotation speed (rad/sec)
}

impl Aeterna3DLogo {
    pub fn new() -> Self {
        Aeterna3DLogo {
            mesh: AeternaMonolithMesh::new(),
            theme: MonolithTheme::titanium(),
            yaw: 0.0,
            pitch: 0.18, // ~10.3 deg tilt to view 3D volume
            speed: 1.6,
        }
    }

    /// Advance rotation by `dt` seconds.
    pub fn update(&mut self, dt: f32) {
        self.yaw += self.speed * dt;
        if self.yaw > core::f32::consts::PI * 2.0 {
            self.yaw -= core::f32::consts::PI * 2.0;
        }
    }

    /// Render monolithic 3D sculpture into `surface`.
    pub fn render(&self, surface: &mut Surface, cx: f32, cy: f32, radius: f32) {
        let (sin_y, cos_y) = (libm::sinf(self.yaw), libm::cosf(self.yaw));
        let (sin_p, cos_p) = (libm::sinf(self.pitch), libm::cosf(self.pitch));

        let rotate_point = |v: Vec3| -> Vec3 {
            // Yaw around Y
            let x1 = v.x * cos_y + v.z * sin_y;
            let z1 = -v.x * sin_y + v.z * cos_y;
            let y1 = v.y;
            // Pitch around X
            let x2 = x1;
            let y2 = y1 * cos_p - z1 * sin_p;
            let z2 = y1 * sin_p + z1 * cos_p;
            Vec3::new(x2, y2, z2)
        };

        // Key light from top-right-front
        let light = Vec3::new(0.40, 0.70, 0.60).normalize();
        let half_vec = Vec3::new(0.40, 0.70, 1.60).normalize();

        let cam_dist = 2.8;
        let fov = 2.4;

        // Soft ambient aura
        {
            let mut cv = Canvas::new(surface.view_mut());
            let aura_rad = radius * 1.30;
            cv.fill_circle(cx, cy, aura_rad, self.theme.aura);
        }

        struct ProjectedFace {
            pts: [(f32, f32); 4],
            depth: f32,
            color: Color,
        }

        let mut projected: Vec<ProjectedFace> = Vec::with_capacity(40);

        let project = |r: Vec3| -> (f32, f32) {
            let z_cam = r.z + cam_dist;
            let scale = (fov / z_cam) * radius;
            (cx + r.x * scale, cy - r.y * scale)
        };

        for quad in &self.mesh.faces {
            let r0 = rotate_point(quad.v[0]);
            let r1 = rotate_point(quad.v[1]);
            let r2 = rotate_point(quad.v[2]);
            let r3 = rotate_point(quad.v[3]);

            // Normal in camera space
            let e1 = r1.sub(r0);
            let e2 = r3.sub(r0);
            let normal = e1.cross(e2).normalize();

            // Backface culling: cull if normal.z <= 0
            if normal.z <= 0.01 {
                continue;
            }

            let avg_z = ((r0.z + r1.z + r2.z + r3.z) * 0.25) + cam_dist;
            if avg_z <= 0.1 { continue; }

            let p0 = project(r0);
            let p1 = project(r1);
            let p2 = project(r2);
            let p3 = project(r3);

            // Shading
            let n_dot_l = (normal.dot(light)).max(0.0);
            let diff = 0.25 + 0.75 * n_dot_l;

            let n_dot_h = (normal.dot(half_vec)).max(0.0);
            let spec = libm::powf(n_dot_h, 12.0) * 0.40;

            let amb = &self.theme.ambient;
            let high = &self.theme.diffuse_highlight;

            let r_base = amb.r() as f32 + (high.r() as f32 - amb.r() as f32) * n_dot_l;
            let g_base = amb.g() as f32 + (high.g() as f32 - amb.g() as f32) * n_dot_l;
            let b_base = amb.b() as f32 + (high.b() as f32 - amb.b() as f32) * n_dot_l;

            let r_final = ((r_base * diff + spec * self.theme.specular.r() as f32).min(255.0)) as u8;
            let g_final = ((g_base * diff + spec * self.theme.specular.g() as f32).min(255.0)) as u8;
            let b_final = ((b_base * diff + spec * self.theme.specular.b() as f32).min(255.0)) as u8;

            projected.push(ProjectedFace {
                pts: [p0, p1, p2, p3],
                depth: avg_z,
                color: Color::rgb(r_final, g_final, b_final),
            });
        }

        // Depth sort back to front
        projected.sort_by(|a, b| b.depth.partial_cmp(&a.depth).unwrap_or(core::cmp::Ordering::Equal));

        // Rasterize solid facets
        {
            let mut px = surface.view_mut();
            for f in &projected {
                fill_triangle(&mut px, f.pts[0], f.pts[1], f.pts[2], f.color);
                fill_triangle(&mut px, f.pts[0], f.pts[2], f.pts[3], f.color);
            }
        }

        // Draw crisp perimeter edges (only true outer/inner edges, no seam clutter)
        {
            let mut cv = Canvas::new(surface.view_mut());
            for edge in &self.mesh.perimeter_edges {
                let r0 = rotate_point(edge.v0);
                let r1 = rotate_point(edge.v1);

                // Check average depth
                let z0 = r0.z + cam_dist;
                let z1 = r1.z + cam_dist;
                if z0 <= 0.1 || z1 <= 0.1 { continue; }

                let p0 = project(r0);
                let p1 = project(r1);

                cv.line(p0.0, p0.1, p1.0, p1.1, 1.2, self.theme.edge);
            }
        }
    }
}

/// Ultra-minimalist Desktop Splash Screen.
///
/// Clean, dark, uncluttered presentation:
/// Just the rotating 3D monolith, subtle ambient lighting, and spaced typography.
pub struct SplashScreen {
    pub logo: Aeterna3DLogo,
    pub text_engine: crate::text::TextEngine,
}

impl SplashScreen {
    pub fn new() -> Self {
        SplashScreen {
            logo: Aeterna3DLogo::new(),
            text_engine: default_text_engine(),
        }
    }

    pub fn update(&mut self, dt: f32) {
        self.logo.update(dt);
    }

    /// Render minimalist desktop splash into `surface`.
    pub fn render(&mut self, surface: &mut Surface) {
        let w = surface.width as f32;
        let h = surface.height as f32;

        // Pure dark space background (#05070B)
        surface.clear(Color::hex(0x05070B).premul());

        // Centered Monolith
        let logo_cy = h * 0.46;
        let logo_radius = (h * 0.20).clamp(70.0, 140.0);
        self.logo.render(surface, w * 0.5, logo_cy, logo_radius);

        // Minimal letter-spaced title: "æ t e r n a"
        let title = "æ  t  e  r  n  a";
        let font_size = 14u16;
        let tw = self.text_engine.measure(0, font_size, title);
        let tx = (w * 0.5 - tw as f32 * 0.5) as i32;
        let ty = (logo_cy + logo_radius + 40.0) as i32;

        let mut cv = Canvas::new(surface.view_mut());
        self.text_engine.draw(&mut cv, tx, ty, 0, font_size, Color::hex(0x64748B), title);
    }
}
