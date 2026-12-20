// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! What the user chose for the look of the desk, as `key=value` lines of a settings file.
//!
//! The desktop keeps the current [`Style`] here; the settings window reads it from
//! [`current`] and asks the desktop for a change with one `key=value`.

use alloc::format;
use alloc::string::String;

use crate::backdrop::Background;
use crate::theme::{self, Theme, ACCENTS};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Style {
    pub night: bool,
    /// Index into [`ACCENTS`].
    pub accent: usize,
    pub background: Background,
    /// Show the coordinates and the scale in the corner.
    pub place: bool,
}

pub const DEFAULT: Style = Style { night: false, accent: 0, background: Background::Waves, place: true };

static mut CURRENT: Style = DEFAULT;

/// The style the desktop uses now.
pub fn current() -> Style { unsafe { CURRENT } }
pub fn set_current(s: Style) { unsafe { CURRENT = s } }

impl Style {
    pub fn theme(&self) -> Theme {
        let a = &ACCENTS[self.accent.min(ACCENTS.len() - 1)];
        if self.night { theme::night(a) } else { theme::day(a) }
    }

    /// Apply `key=value`. Unknown keys and values change nothing and return false.
    pub fn set(&mut self, line: &str) -> bool {
        let Some((k, v)) = line.trim().split_once('=') else { return false };
        match (k, v) {
            ("theme", "day") => self.night = false,
            ("theme", "night") => self.night = true,
            ("place", "yes") => self.place = true,
            ("place", "no") => self.place = false,
            ("accent", v) => match ACCENTS.iter().position(|a| a.id == v) { Some(i) => self.accent = i, None => return false },
            ("background", v) => match Background::ALL.iter().find(|b| b.id() == v) { Some(b) => self.background = *b, None => return false },
            _ => return false,
        }
        true
    }

    /// The settings file. Lines that are not understood are skipped.
    pub fn parse(text: &str) -> Style {
        let mut s = DEFAULT;
        for l in text.lines() { s.set(l); }
        s
    }

    pub fn to_text(&self) -> String {
        format!("theme={}\naccent={}\nbackground={}\nplace={}\n", if self.night { "night" } else { "day" },
            ACCENTS[self.accent].id, self.background.id(), if self.place { "yes" } else { "no" })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_round_trip() {
        for night in [false, true] {
            for accent in 0..ACCENTS.len() {
                for background in Background::ALL {
                    let s = Style { night, accent, background, place: night };
                    assert_eq!(Style::parse(&s.to_text()), s);
                }
            }
        }
        assert_eq!(Style::parse("accent=nothing\nhello\n"), DEFAULT);
    }
}
