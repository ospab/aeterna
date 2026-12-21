// SPDX-License-Identifier: AGPL-3.0-only
//! Inert resource store for trusted fixture modules. No network, import scanning,
//! JavaScript evaluation, or graph traversal. Obtain decoded import specifiers
//! from the real engine's loader callback, not source-text searches.

use alloc::collections::BTreeMap;
use alloc::string::String;

use crate::module_discovery::{self as discovery, MAX_SOURCE_REF};
use crate::url::Url;

pub const MAX_MODULE_BYTES: usize = 256 * 1024;
pub const MAX_TOTAL_BYTES: usize = 1024 * 1024;
pub const MAX_MODULES: usize = 32;

/// Canonical URL key for the supported fixture URL subset; the query remains part
/// of the key. Fragments are not supported. Construction stays inside the store.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ModuleId(String);

impl ModuleId {
    pub fn as_str(&self) -> &str { &self.0 }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidDocumentUrl,
    InvalidUrl,
    CrossOrigin,
    UnsupportedSpecifier,
    UnknownReferrer,
    ResponseUrlMismatch,
    UnsupportedMime,
    InvalidUtf8,
    ModuleTooLarge,
    TotalTooLarge,
    TooManyModules,
    ConflictingResource,
}

pub struct Resources {
    base: Url,
    loaded: BTreeMap<ModuleId, String>,
    wire_bytes: usize,
}

fn valid_escapes(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if !bytes.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                || !bytes.get(i + 2).is_some_and(u8::is_ascii_hexdigit) { return false; }
            i += 2;
        }
        i += 1;
    }
    true
}

fn id_for(url: Url) -> Result<ModuleId, Error> {
    let key = url.to_string();
    if url.fragment.is_some() || !valid_escapes(&key)
        || key.len() > MAX_SOURCE_REF {
        return Err(Error::InvalidUrl);
    }
    Ok(ModuleId(key))
}

fn resolve(base: &Url, reference: &str) -> Result<ModuleId, Error> {
    // Module specifiers are exact decoded strings, unlike whitespace-trimmed HTML.
    if reference.trim() != reference { return Err(Error::InvalidUrl); }
    match discovery::resolve(base, reference) {
        Ok(url) => id_for(url),
        Err(discovery::Error::CrossOrigin) => Err(Error::CrossOrigin),
        Err(_) => Err(Error::InvalidUrl),
    }
}

// Deliberately small JavaScript media-type allowlist. Reject other parameters
// rather than guessing, and validate UTF-8 bytes separately.
fn javascript_mime(content_type: &str) -> bool {
    if content_type.len() > 128 { return false; }
    let mut parts = content_type.split(';');
    let mime = parts.next().unwrap_or("").trim_matches([' ', '\t']);
    let essence = ["text/javascript", "application/javascript", "text/ecmascript", "application/ecmascript"];
    if !essence.iter().any(|kind| mime.eq_ignore_ascii_case(kind)) { return false; }
    match (parts.next(), parts.next()) {
        (None, None) => true,
        (Some(param), None) => {
            let Some((name, value)) = param.trim_matches([' ', '\t']).split_once('=') else { return false; };
            name.eq_ignore_ascii_case("charset")
                && ["utf-8", "\"utf-8\""].iter().any(|charset| value.eq_ignore_ascii_case(charset))
        }
        _ => false,
    }
}

impl Resources {
    pub fn new(final_page_url: &str) -> Result<Self, Error> {
        let base = discovery::trusted_document_url(final_page_url).map_err(|_| Error::InvalidDocumentUrl)?;
        let mut document = base.clone();
        document.fragment = None;
        id_for(document).map_err(|_| Error::InvalidDocumentUrl)?;
        Ok(Self { base, loaded: BTreeMap::new(), wire_bytes: 0 })
    }

    /// Convert a validated same-origin, absolute external entry URL to a key.
    pub fn entry_id(&self, external: &Url) -> Result<ModuleId, Error> {
        let raw = external.to_string();
        let checked = discovery::trusted_document_url(&raw).map_err(|_| Error::InvalidUrl)?;
        resolve(&self.base, &checked.to_string())
    }

    /// Existing referrer only. Supports ./, ../ and / but not bare package names,
    /// absolute/network-path references, query-only aliases or import maps.
    pub fn resolve_import(&self, referrer: &ModuleId, specifier: &str) -> Result<ModuleId, Error> {
        if !self.loaded.contains_key(referrer) { return Err(Error::UnknownReferrer); }
        if specifier.starts_with("//") || !["./", "../", "/"].iter().any(|p| specifier.starts_with(p)) {
            return Err(Error::UnsupportedSpecifier);
        }
        let base = Url::parse(referrer.as_str()).ok_or(Error::InvalidUrl)?;
        resolve(&base, specifier)
    }

    /// Admit already available bytes into the store. No redirects (even within
    /// the same origin), transcodes, fetches, or solver state are performed here.
    /// A duplicate with the same bytes is idempotent and only charged once.
    pub fn insert(&mut self, requested: &ModuleId, response_url: &str, content_type: &str, body: &[u8])
        -> Result<(), Error>
    {
        let response = discovery::trusted_document_url(response_url).map_err(|_| Error::InvalidUrl)?;
        let actual = resolve(&self.base, &response.to_string())?;
        if requested != &actual { return Err(Error::ResponseUrlMismatch); }
        if !javascript_mime(content_type) { return Err(Error::UnsupportedMime); }
        if body.len() > MAX_MODULE_BYTES { return Err(Error::ModuleTooLarge); }
        let source = core::str::from_utf8(body).map_err(|_| Error::InvalidUtf8)?;
        if let Some(prior) = self.loaded.get(&actual) {
            return if prior == source { Ok(()) } else { Err(Error::ConflictingResource) };
        }
        if self.loaded.len() >= MAX_MODULES { return Err(Error::TooManyModules); }
        let next = self.wire_bytes + body.len();
        if next > MAX_TOTAL_BYTES { return Err(Error::TotalTooLarge); }
        self.loaded.insert(actual, String::from(source));
        self.wire_bytes = next;
        Ok(())
    }

    pub fn source(&self, id: &ModuleId) -> Option<&str> {
        self.loaded.get(id).map(|s| s.strip_prefix('\u{FEFF}').unwrap_or(s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const PAGE: &str = "https://example.test/fixture/index.html";

    fn store(data: &mut Resources, path: &str, src: &[u8]) -> ModuleId {
        let url = Url::parse(&alloc::format!("https://example.test{path}")).unwrap();
        let key = data.entry_id(&url).unwrap();
        data.insert(&key, key.as_str(), "text/javascript", src).unwrap();
        key
    }

    #[test]
    fn checked_in_vite_payloads_resolve_without_reading_import_syntax() {
        let html = include_str!("../tests/fixtures/vite-entry/index.html");
        let entries = discovery::discover(html, PAGE).unwrap();
        let discovery::Entry::External(url) = &entries[0] else { panic!("module expected"); };
        let mut data = Resources::new(PAGE).unwrap();
        let entry = data.entry_id(url).unwrap();
        let content = include_str!("../tests/fixtures/vite-entry/entry.js");
        data.insert(&entry, entry.as_str(), "Text/JavaScript; charset=\"UTF-8\"", content.as_bytes()).unwrap();
        // An engine would supply "./view.js" to this resolver.
        let view = data.resolve_import(&entry, "./view.js").unwrap();
        assert_eq!(view.as_str(), "https://example.test/fixture/view.js");
        let view_code = include_str!("../tests/fixtures/vite-entry/view.js");
        data.insert(&view, view.as_str(), "application/javascript", view_code.as_bytes()).unwrap();
        assert_eq!(data.source(&view), Some(view_code));
        assert_eq!(data.resolve_import(&entry, "../root.js?v=1").unwrap().as_str(), "https://example.test/root.js?v=1");
    }

    #[test]
    fn duplicate_paths_and_cyclic_callbacks_keep_canonical_identity() {
        let mut data = Resources::new(PAGE).unwrap();
        let a = store(&mut data, "/fixture/a.js", b"import './b.js';");
        let b = store(&mut data, "/fixture/b.js", b"import './a.js';");
        assert_eq!(data.resolve_import(&a, "./sub/../b.js"), Ok(b.clone()));
        assert_eq!(data.resolve_import(&b, "/fixture/a.js"), Ok(a.clone()));
        let wire = data.wire_bytes;
        assert_eq!(data.insert(&a, "HTTPS://EXAMPLE.TEST:443/fixture/./a.js", "text/javascript", b"import './b.js';"), Ok(()));
        assert_eq!(data.wire_bytes, wire);
        assert_eq!(data.insert(&a, a.as_str(), "text/javascript", b"changed"), Err(Error::ConflictingResource));
        assert_eq!(data.source(&a), Some("import './b.js';"));
    }

    #[test]
    fn rejects_other_origins_redirects_mime_bad_text_and_unsupported_specifiers() {
        let mut data = Resources::new(PAGE).unwrap();
        let key = store(&mut data, "/fixture/main.js", b"");
        assert_eq!(data.insert(&key, "https://other.test/main.js", "text/javascript", b""), Err(Error::CrossOrigin));
        assert_eq!(data.insert(&key, "https://example.test/fixture/other.js", "text/javascript", b""), Err(Error::ResponseUrlMismatch));
        for mime in ["", "text/html", "application/json", "text/javascript; charset=latin1", "text/javascript; charset=utf-8; charset=utf-8"] {
            assert_eq!(data.insert(&key, key.as_str(), mime, b""), Err(Error::UnsupportedMime), "{mime}");
        }
        assert_eq!(data.insert(&key, key.as_str(), "text/javascript", &[0xff]), Err(Error::InvalidUtf8));
        for specifier in ["react", "//other.test/x.js", "https://example.test/x.js", "?key"] {
            assert_eq!(data.resolve_import(&key, specifier), Err(Error::UnsupportedSpecifier), "{specifier}");
        }
        for specifier in ["./%2e%2e/x.js", "./%2e/../x.js", "./x.js#part", "./%xx.js", "./x.js ", "./x\\y.js"] {
            assert_eq!(data.resolve_import(&key, specifier), Err(Error::InvalidUrl), "{specifier}");
        }
    }

    #[test]
    fn hard_limits_count_wire_bytes_before_decoding_and_only_unique_resources() {
        let mut data = Resources::new(PAGE).unwrap();
        let big = alloc::vec![b'x'; MAX_MODULE_BYTES];
        for i in 0..MAX_TOTAL_BYTES/MAX_MODULE_BYTES {
            store(&mut data, &alloc::format!("/{i}.js"), &big);
        }
        assert_eq!(data.wire_bytes, MAX_TOTAL_BYTES);
        let id = data.entry_id(&Url::parse("https://example.test/extra.js").unwrap()).unwrap();
        assert_eq!(data.insert(&id, id.as_str(), "text/javascript", &alloc::vec![b'x'; MAX_MODULE_BYTES + 1]), Err(Error::ModuleTooLarge));
        assert_eq!(data.insert(&id, id.as_str(), "text/javascript", b"x"), Err(Error::TotalTooLarge));
        assert_eq!(data.source(&id), None);

        let mut data = Resources::new(PAGE).unwrap();
        let id = store(&mut data, "/bom.js", b"\xef\xbb\xbfx");
        assert_eq!(data.source(&id), Some("x"));
        assert_eq!(data.wire_bytes, 4);
        for i in 1..MAX_MODULES { store(&mut data, &alloc::format!("/{i}.js"), b""); }
        let extra = data.entry_id(&Url::parse("https://example.test/extra.js").unwrap()).unwrap();
        assert_eq!(data.insert(&extra, extra.as_str(), "text/javascript", b""), Err(Error::TooManyModules));
        assert_eq!(data.resolve_import(&extra, "./x.js"), Err(Error::UnknownReferrer));
    }
}
