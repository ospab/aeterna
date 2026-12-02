// SPDX-License-Identifier: AGPL-3.0-only
//! Surf: a small web browser for ospab.os.
//!
//! One engine (`surf-engine`), two front ends:
//! * [`Surf`]: the desktop application (`oos-ui`), hosted by the desktop program.
//! * [`tui`]: the full-screen console version, started by `main.rs`.

#![no_std]

extern crate alloc;

#[cfg(feature = "ring3")]
mod gui;
#[cfg(feature = "ring3")]
pub mod net;
#[cfg(feature = "ring3")]
pub mod tui;

#[cfg(feature = "ring3")]
pub use gui::Surf;

/// Where free text in the address bar goes (`%s` is the encoded query).
pub const SEARCH_URL: &str = "https://duckduckgo.com/html/?q=%s";
