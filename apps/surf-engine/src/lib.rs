// SPDX-License-Identifier: AGPL-3.0-only
//! Surf engine: everything a browser needs except pixels and the network.
//!
//! * [`url`]: URL parsing and relative resolution.
//! * [`charset`]: bytes to text (UTF-8, Latin-1, Windows-1252, Windows-1251).
//! * [`html`]: tolerant tokenizer and tree builder, entities.
//! * [`css`]: a small stylesheet model (tag, class and id selectors).
//! * [`layout`]: boxes to wrapped lines, tables, lists, forms, links.
//! * [`browser`]: loading a document through a [`browser::Fetcher`], history.
//!
//! The crate is `no_std` + `alloc`; `cargo test` runs on the host.

#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod browser;
pub mod charset;
pub mod css;
pub mod dom_edit;
pub mod external_styles;
pub mod html;
pub mod module_discovery;
pub mod module_resources;
pub mod i18n;
pub mod inflate;
pub mod png;
pub mod profile;
pub mod layout;
pub mod script_document;
pub mod url;

pub use browser::{Doc, Fetcher, Nav, Response};
pub use layout::{Cfg, Measure, Page};
pub use url::Url;
