// SPDX-License-Identifier: AGPL-3.0-only
//! Design tokens.
//!
//! Windows are flat: square corners, no shadow, no transparency. Their greys are neutral; the one
//! colour is the accent the user chose ([`ACCENTS`]). As `mark` it says "look here": pointers to
//! windows outside the view, the selected row of the prompt, the window the keyboard goes to in
//! the overview. The focused window is the one whose title strip is inverted.
//!
//! [`day`] and [`night`] make a theme from an accent.

use crate::color::Color;
use crate::text::FontId;

/// Colour tokens.
#[derive(Clone, Copy, Debug)]
pub struct Palette {
    /// The desk without a picture.
    pub mat: Color,
    /// Grid background: fine lines, and every fifth line.
    pub mat_line: Color,
    pub mat_line_strong: Color,
    /// Text printed on the desk.
    pub mat_ink: Color,
    /// The single signal colour, and the text on it.
    pub mark: Color,
    pub mark_ink: Color,

    /// Deepest level inside a window.
    pub bg0: Color,
    /// Window background.
    pub bg1: Color,
    /// Grouped content on a window.
    pub surface: Color,
    /// Popovers and menus.
    pub elevated: Color,
    /// Inset fields (text entry).
    pub field: Color,
    /// Control fills (buttons, toggles off).
    pub control: Color,
    pub control_hover: Color,
    pub control_pressed: Color,
    /// Separators and outlines (translucent).
    pub hairline: Color,
    pub hairline_strong: Color,
    /// Hover/selection washes (translucent).
    pub hover: Color,
    pub selected_inactive: Color,
    pub text: Color,
    pub text_secondary: Color,
    pub text_disabled: Color,
    pub text_on_accent: Color,
    /// Accent fill (primary buttons, toggles, checkmarks).
    pub accent: Color,
    pub accent_hover: Color,
    pub accent_pressed: Color,
    /// Accent used as text/icon colour.
    pub accent_text: Color,
    /// Translucent accent for selections and focus rings.
    pub accent_wash: Color,
    pub focus_ring: Color,
    pub danger: Color,
    pub danger_text: Color,
    pub success: Color,
    pub warning: Color,
    pub shadow: Color,
    /// The 16 terminal colours.
    pub ansi: [Color; 16],
}

/// Corner radii.
#[derive(Clone, Copy, Debug)]
pub struct Radii {
    pub sm: i32,
    pub md: i32,
    pub lg: i32,
    pub window: i32,
}

/// Spacing scale (4-px grid).
#[derive(Clone, Copy, Debug)]
pub struct Spacing {
    pub xxs: i32,
    pub xs: i32,
    pub sm: i32,
    pub md: i32,
    pub lg: i32,
    pub xl: i32,
    pub xxl: i32,
}

/// One step of the type scale.
#[derive(Clone, Copy, Debug)]
pub struct TypeStyle {
    pub font: FontId,
    pub size: u16,
    /// Line box height in px.
    pub line: i32,
}

/// Type scale. Font ids refer to [`crate::fonts`]: 0 = UI regular,
/// 1 = UI semibold, 2 = monospace.
#[derive(Clone, Copy, Debug)]
pub struct TypeScale {
    pub caption: TypeStyle,
    pub small: TypeStyle,
    pub body: TypeStyle,
    pub body_strong: TypeStyle,
    pub title: TypeStyle,
    pub headline: TypeStyle,
    pub mono: TypeStyle,
}

/// Motion durations (ms). Easing is cubic ease-out everywhere.
#[derive(Clone, Copy, Debug)]
pub struct Motion {
    pub fast: u32,
    pub normal: u32,
    pub slow: u32,
    /// Caret blink half-period.
    pub caret_blink: u32,
}

/// Component metrics.
#[derive(Clone, Copy, Debug)]
pub struct Metrics {
    pub control_h: i32,
    pub row_h: i32,
    pub titlebar_h: i32,
    pub topbar_h: i32,
    pub scrollbar_w: i32,
    pub focus_ring_w: i32,
}

#[derive(Clone, Copy, Debug)]
pub struct Theme {
    pub color: Palette,
    pub radius: Radii,
    pub space: Spacing,
    pub text: TypeScale,
    pub motion: Motion,
    pub metrics: Metrics,
}

pub const UI: FontId = 0;
pub const UI_SEMIBOLD: FontId = 1;
pub const MONO: FontId = 2;

const RADIUS: Radii = Radii { sm: 2, md: 2, lg: 2, window: 0 };
const SPACE: Spacing = Spacing { xxs: 2, xs: 4, sm: 8, md: 12, lg: 16, xl: 24, xxl: 32 };
const TEXT: TypeScale = TypeScale {
    caption: TypeStyle { font: UI, size: 11, line: 14 },
    small: TypeStyle { font: UI, size: 12, line: 16 },
    body: TypeStyle { font: UI, size: 13, line: 18 },
    body_strong: TypeStyle { font: UI_SEMIBOLD, size: 13, line: 18 },
    title: TypeStyle { font: UI_SEMIBOLD, size: 15, line: 20 },
    headline: TypeStyle { font: UI_SEMIBOLD, size: 20, line: 26 },
    mono: TypeStyle { font: MONO, size: 13, line: 18 },
};
const MOTION: Motion = Motion { fast: 90, normal: 160, slow: 240, caret_blink: 530 };
const METRICS: Metrics = Metrics { control_h: 28, row_h: 28, titlebar_h: 28, topbar_h: 28, scrollbar_w: 10, focus_ring_w: 2 };

/// An accent colour and the background colours that go with it.
#[derive(Clone, Copy, Debug)]
pub struct Accent {
    pub id: &'static str,
    pub name: &'static str,
    /// Filled controls; white text is readable on it.
    pub fill: u32,
    /// As text on a dark window.
    pub on_dark: u32,
    /// Background pictures, dark to light.
    pub ramp: [u32; 4],
}

pub const ACCENTS: &[Accent] = &[
    Accent { id: "blue", name: "Blue", fill: 0x1F5FA8, on_dark: 0x8FBCEB, ramp: [0x0C1E38, 0x1C4C82, 0x5E9BC8, 0xF2D3B0] },
    Accent { id: "teal", name: "Teal", fill: 0x14696C, on_dark: 0x7CCBCB, ramp: [0x08262B, 0x135458, 0x57A79B, 0xEADFB4] },
    Accent { id: "orange", name: "Orange", fill: 0xA94A12, on_dark: 0xF2AE7E, ramp: [0x2A1420, 0x7C2B23, 0xDE7A38, 0xF9DDA4] },
    Accent { id: "red", name: "Red", fill: 0xA62B3A, on_dark: 0xF09DA4, ramp: [0x250F1F, 0x6E1D33, 0xC9525A, 0xF5C7B4] },
    Accent { id: "violet", name: "Violet", fill: 0x6645A0, on_dark: 0xC3ABEC, ramp: [0x191232, 0x453076, 0x9A72B8, 0xF3C9C4] },
    Accent { id: "grey", name: "Grey", fill: 0x46525E, on_dark: 0xB4C0CB, ramp: [0x171A1E, 0x3A424A, 0x828D97, 0xD9DDE0] },
];

/// `c` with every channel moved `n`/256 of the way to `to` (0 or 255).
const fn toward(c: u32, to: u32, n: u32) -> Color {
    const fn f(v: u32, to: u32, n: u32) -> u32 { (v * (256 - n) + to * n) / 256 }
    Color::hex(f(c >> 16 & 255, to, n) << 16 | f(c >> 8 & 255, to, n) << 8 | f(c & 255, to, n))
}

impl Accent {
    /// Background colours, dark to light. At night the light end is cut off.
    pub const fn colors(&self, night: bool) -> [Color; 4] {
        let r = self.ramp;
        if night { [toward(r[0], 0, 130), toward(r[0], 0, 30), toward(r[1], 0, 40), toward(r[2], 0, 80)] }
        else { [Color::hex(r[0]), Color::hex(r[1]), Color::hex(r[2]), Color::hex(r[3])] }
    }
}

/// Pale windows.
pub const fn day(a: &Accent) -> Theme {
    let accent = Color::hex(a.fill);
    Theme {
        color: Palette {
            mat: toward(a.ramp[1], 0, 40),
            mat_line: toward(a.ramp[1], 255, 8),
            mat_line_strong: toward(a.ramp[1], 255, 44),
            mat_ink: Color::hex(0xEDF0F3),
            mark: accent,
            mark_ink: Color::hex(0xFFFFFF),

            bg0: Color::hex(0xDFE1E4),
            bg1: Color::hex(0xF4F5F6),
            surface: Color::hex(0xE9EBED),
            elevated: Color::hex(0xFCFCFD),
            field: Color::hex(0xFFFFFF),
            control: Color::hex(0xDFE2E5),
            control_hover: Color::hex(0xD3D7DB),
            control_pressed: Color::hex(0xC5CACF),
            hairline: Color::rgba(0x10, 0x16, 0x1E, 34),
            hairline_strong: Color::rgba(0x10, 0x16, 0x1E, 84),
            hover: Color::rgba(0x10, 0x16, 0x1E, 14),
            selected_inactive: Color::rgba(0x10, 0x16, 0x1E, 26),
            text: Color::hex(0x171A1E),
            text_secondary: Color::hex(0x4E555D),
            text_disabled: Color::hex(0x8B929A),
            text_on_accent: Color::hex(0xFFFFFF),
            accent,
            accent_hover: toward(a.fill, 255, 28),
            accent_pressed: toward(a.fill, 0, 48),
            accent_text: toward(a.fill, 0, 24),
            accent_wash: accent.with_alpha(56),
            focus_ring: accent.with_alpha(190),
            danger: Color::hex(0xB8322B),
            danger_text: Color::hex(0xA22B25),
            success: Color::hex(0x1E7A44),
            warning: Color::hex(0x8A5A00),
            shadow: Color::black_a(70),
            ansi: [
                Color::hex(0x171A1E), Color::hex(0xB3322C), Color::hex(0x1F7A45), Color::hex(0x8A5A00),
                Color::hex(0x1E55A8), Color::hex(0x8A3A86), Color::hex(0x0F6E74), Color::hex(0x4E555D),
                Color::hex(0x767D85), Color::hex(0xCB3F38), Color::hex(0x1F7A45), Color::hex(0x8A5A00),
                Color::hex(0x2C66BF), Color::hex(0x9C4798), Color::hex(0x0F6E74), Color::hex(0x171A1E),
            ],
        },
        radius: RADIUS, space: SPACE, text: TEXT, motion: MOTION, metrics: METRICS,
    }
}

/// Dark windows.
pub const fn night(a: &Accent) -> Theme {
    let accent = Color::hex(a.fill);
    let light = Color::hex(a.on_dark);
    Theme {
        color: Palette {
            mat: toward(a.ramp[0], 0, 70),
            mat_line: toward(a.ramp[0], 255, 4),
            mat_line_strong: toward(a.ramp[0], 255, 26),
            mat_ink: Color::hex(0xC3C9CF),
            mark: accent,
            mark_ink: Color::hex(0xFFFFFF),

            bg0: Color::hex(0x141618),
            bg1: Color::hex(0x1E2124),
            surface: Color::hex(0x272A2E),
            elevated: Color::hex(0x2D3135),
            field: Color::hex(0x16181A),
            control: Color::hex(0x363B40),
            control_hover: Color::hex(0x41474D),
            control_pressed: Color::hex(0x2C3034),
            hairline: Color::rgba(0xE4, 0xEA, 0xF0, 28),
            hairline_strong: Color::rgba(0xE4, 0xEA, 0xF0, 64),
            hover: Color::rgba(0xE4, 0xEA, 0xF0, 14),
            selected_inactive: Color::rgba(0xE4, 0xEA, 0xF0, 24),
            text: Color::hex(0xE8EAEC),
            text_secondary: Color::hex(0xA8AEB5),
            text_disabled: Color::hex(0x70777E),
            text_on_accent: Color::hex(0xFFFFFF),
            accent,
            accent_hover: toward(a.fill, 255, 28),
            accent_pressed: toward(a.fill, 0, 48),
            accent_text: light,
            accent_wash: light.with_alpha(58),
            focus_ring: light.with_alpha(170),
            danger: Color::hex(0xC0403A),
            danger_text: Color::hex(0xF19A93),
            success: Color::hex(0x6CC58F),
            warning: Color::hex(0xDDAA4C),
            shadow: Color::black_a(110),
            ansi: [
                Color::hex(0x666D74), Color::hex(0xE27A72), Color::hex(0x78C796), Color::hex(0xDDAA4C),
                Color::hex(0x7FAAE6), Color::hex(0xC793C9), Color::hex(0x6FC3C6), Color::hex(0xCBD0D5),
                Color::hex(0x8F969D), Color::hex(0xF19A93), Color::hex(0x98DDB2), Color::hex(0xF0C675),
                Color::hex(0xA3C4F3), Color::hex(0xDDB0DE), Color::hex(0x93DADC), Color::hex(0xFFFFFF),
            ],
        },
        radius: RADIUS, space: SPACE, text: TEXT, motion: MOTION, metrics: METRICS,
    }
}

pub const DAY: Theme = day(&ACCENTS[0]);
pub const NIGHT: Theme = night(&ACCENTS[0]);

impl Palette {
    /// Every colour a widget can have copied into itself, in a fixed order. Used to repaint open
    /// windows when the theme changes ([`crate::ui::Ui::retheme`]).
    pub fn tokens(&self) -> [Color; 30] {
        [
            self.bg1, self.surface, self.elevated, self.field, self.bg0, self.control, self.control_hover, self.control_pressed,
            self.hairline, self.hairline_strong, self.hover, self.selected_inactive, self.text, self.text_secondary,
            self.text_disabled, self.accent_text, self.accent, self.accent_hover, self.accent_pressed, self.accent_wash,
            self.focus_ring, self.danger_text, self.danger, self.success, self.warning, self.mark, self.mark_ink,
            self.mat, self.mat_ink, self.shadow,
        ]
    }

    /// `c` from the palette `self` translated to the palette `to`; other colours stay.
    pub fn translate(&self, c: Color, to: &Palette) -> Color {
        let i = self.tokens().iter().position(|t| *t == c).map(|i| to.tokens()[i]);
        i.or_else(|| self.ansi.iter().position(|t| *t == c).map(|i| to.ansi[i])).unwrap_or(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_contrast() {
        for t in ACCENTS.iter().flat_map(|a| [day(a), night(a)]) {
            let c = t.color;
            for bg in [c.bg1, c.surface, c.elevated, c.field] {
                assert!(c.text.contrast(bg) >= 10.0, "primary on {:?}", bg);
                assert!(c.text_secondary.contrast(bg) >= 4.5, "secondary on {:?}", bg);
                assert!(c.accent_text.contrast(bg) >= 4.5);
                assert!(c.danger_text.contrast(bg) >= 4.5);
            }
            assert!(c.text_on_accent.contrast(c.accent) >= 4.5);
            assert!(c.text_on_accent.contrast(c.danger) >= 4.5);
            assert!(c.mat_ink.contrast(c.mat) >= 4.5);
            assert!(c.mark_ink.contrast(c.mark) >= 4.5);
            for a in &c.ansi { assert!(a.contrast(c.bg1) >= 2.5); }
        }
    }
}
