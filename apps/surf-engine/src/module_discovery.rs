// SPDX-License-Identifier: AGPL-3.0-only
//! Inspect trusted test HTML for ES-module entrypoints. This API never fetches,
//! loads or executes code. The tolerant HTML tokenizer is not a security parser
//! for enabling scripts in untrusted navigation.

use alloc::string::String;
use alloc::vec::Vec;

use crate::html::{tokenize, Token};
use crate::url::Url;

pub const MAX_DOCUMENT: usize = 1024 * 1024;
pub const MAX_ENTRIES: usize = 32;
pub const MAX_SOURCE_REF: usize = 4 * 1024;
pub const MAX_INLINE_BYTES: usize = 64 * 1024;
const MAX_INERT_DEPTH: usize = 96;

#[derive(Debug, PartialEq, Eq)]
pub enum Entry {
    Inline(String),
    External(Url),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    DocumentTooLarge,
    TooManyEntries,
    InlineBudget,
    InertDepth,
    InvalidDocumentUrl,
    InvalidSource,
    CrossOrigin,
    UnsupportedBase,
    UnclosedModule,
}

fn html_space(c: char) -> bool { matches!(c, '\t' | '\n' | '\x0c' | '\r' | ' ') }

fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attrs.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

// Conservative URL subset for fixtures. Validate authority *before* the tolerant
// URL parser so an invalid port or discarded userinfo cannot masquerade as an
// allowed origin. There are deliberately no credentials, IPv6 literals or IDNs.
fn valid_absolute(s: &str) -> bool {
    let Some((scheme, tail)) = s.split_once("://") else { return false; };
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") { return false; }
    let authority = tail.split(['/', '?', '#']).next().unwrap_or("");
    let host = if let Some((host, port)) = authority.split_once(':') {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) || port.parse::<u16>().is_err() { return false; }
        host
    } else {
        authority
    };
    !host.is_empty() && host.split('.').all(|label| {
        !label.is_empty() && !label.starts_with('-') && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

// The shared URL resolver only removes literal dot segments. Reject encoded
// equivalents before its normalization can erase evidence of the input alias.
fn unambiguous_path(raw: &str) -> bool {
    raw.split(['?', '#']).next().unwrap_or("").split('/').all(|segment| {
        !["%2e", ".%2e", "%2e.", "%2e%2e"].iter().any(|dot| segment.eq_ignore_ascii_case(dot))
    })
}

fn unambiguous(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_SOURCE_REF && !s.starts_with('#') && unambiguous_path(s)
        && !s.bytes().any(|b| b <= b' ' || b == 0x7f || b == b'\\')
}

pub(crate) fn resolve(base: &Url, raw: &str) -> Result<Url, Error> {
    let reference = raw.trim_matches(html_space);
    if !unambiguous(reference) { return Err(Error::InvalidSource); }
    let scheme_part = reference.split(['/', '?', '#']).next().unwrap_or("");
    if scheme_part.contains(':') && !valid_absolute(reference) { return Err(Error::InvalidSource); }
    if reference.starts_with("//") {
        let absolute = alloc::format!("{}:{}", base.scheme, reference);
        if !valid_absolute(&absolute) { return Err(Error::InvalidSource); }
    }
    let url = base.resolve(reference).ok_or(Error::InvalidSource)?;
    if url.scheme != base.scheme || url.host != base.host || url.port != base.port {
        return Err(Error::CrossOrigin);
    }
    if url.to_string().len() > MAX_SOURCE_REF { return Err(Error::InvalidSource); }
    Ok(url)
}

fn inert(tag: &str) -> bool {
    matches!(tag, "template" | "noscript" | "svg" | "math" | "iframe" | "xmp" | "noembed" | "noframes")
}

pub(crate) fn trusted_document_url(raw: &str) -> Result<Url, Error> {
    if !unambiguous(raw) || !valid_absolute(raw) { return Err(Error::InvalidDocumentUrl); }
    Url::parse(raw).ok_or(Error::InvalidDocumentUrl)
}

/// Return entries in HTML source order, not scheduling order. Inline source is
/// raw text (no entity expansion). `src` overrides inline content even if empty,
/// in which case discovery fails. Redirect, MIME, CORS, import graphs, async
/// scheduling and CSP are intentionally outside this API. A page <base href>
/// fails closed instead of silently resolving from the wrong base.
pub fn discover(html: &str, final_page_url: &str) -> Result<Vec<Entry>, Error> {
    if html.len() > MAX_DOCUMENT { return Err(Error::DocumentTooLarge); }
    let base = trusted_document_url(final_page_url)?;
    let tokens = tokenize(html);
    let mut tokens = tokens.into_iter();
    let mut inert_stack: Vec<String> = Vec::new();
    let mut entries = Vec::new();
    let mut inline_bytes = 0usize;

    while let Some(token) = tokens.next() {
        match token {
            Token::End(tag) if inert_stack.last() == Some(&tag) => { inert_stack.pop(); }
            Token::Start { tag, self_closing, .. } if inert(&tag) => {
                if self_closing && matches!(tag.as_str(), "svg" | "math") { continue; }
                if inert_stack.len() == MAX_INERT_DEPTH { return Err(Error::InertDepth); }
                inert_stack.push(tag);
            }
            Token::Start { tag, attrs, .. } if inert_stack.is_empty() => {
                if tag == "base" && attr(&attrs, "href").is_some() { return Err(Error::UnsupportedBase); }
                if tag != "script" || !attr(&attrs, "type")
                    .is_some_and(|kind| kind.trim_matches(html_space).eq_ignore_ascii_case("module")) {
                    continue;
                }
                if entries.len() == MAX_ENTRIES { return Err(Error::TooManyEntries); }
                let (body, close) = match tokens.next() {
                    Some(Token::Text(body)) => (body, tokens.next()),
                    close => (String::new(), close),
                };
                if !matches!(close, Some(Token::End(tag)) if tag == "script") {
                    return Err(Error::UnclosedModule);
                }
                if let Some(src) = attr(&attrs, "src") {
                    entries.push(Entry::External(resolve(&base, src)?));
                } else {
                    inline_bytes += body.len();
                    if inline_bytes > MAX_INLINE_BYTES { return Err(Error::InlineBudget); }
                    entries.push(Entry::Inline(body));
                }
            }
            _ => {}
        }
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    const PAGE: &str = "https://example.test/dir/page.html";

    #[test]
    fn published_vite_fixture_discovers_only_its_module_entry() {
        let html = include_str!("../tests/fixtures/vite-entry/index.html");
        let entries = discover(html, PAGE).unwrap();
        assert_eq!(entries, alloc::vec![
            Entry::External(Url::parse("https://example.test/dir/entry.js").unwrap()),
        ]);
    }

    #[test]
    fn vite_fixture_preserves_order_case_raw_text_and_attribute_precedence() {
        let entries = discover(r#"
            <!-- <script type=module src=/ignore.js></script> -->
            <SCRIPT TYPE=' MoDuLe ' src="/assets/vite.js?v=1&amp;cache=yes" crossorigin>ignored source</SCRIPT>
            <script src="/classic.js"></script>
            <script type=module>export const value = "&amp; </scriptish> <script>";</script>
            <script type=module src=./view.js src=//other.test/x.js></script>
            <script type=importmap>{"imports":{}}</script>
            <script type=module src=../shared/main.js#part></script>
        "#, PAGE).unwrap();
        assert_eq!(entries, alloc::vec![
            Entry::External(Url::parse("https://example.test/assets/vite.js?v=1&cache=yes").unwrap()),
            Entry::Inline(String::from("export const value = \"&amp; </scriptish> <script>\";")),
            Entry::External(Url::parse("https://example.test/dir/view.js").unwrap()),
            Entry::External(Url::parse("https://example.test/shared/main.js#part").unwrap()),
        ]);
    }

    #[test]
    fn inert_or_raw_markup_does_not_create_module_entries() {
        let fake = "<script type=module src=/ignore.js></script>";
        let html = alloc::format!(
            "<template><template>{fake}</template>{fake}</template><noscript>{fake}</noscript><svg>{fake}</svg><math>{fake}</math><iframe>{fake}</iframe><textarea>{fake}</textarea><script>const s = '<script type=module src=/ignore.js>';</script><script type=module src=/real.js></script>"
        );
        let entries = discover(&html, PAGE).unwrap();
        assert_eq!(entries, alloc::vec![Entry::External(Url::parse("https://example.test/real.js").unwrap())]);
    }

    #[test]
    fn rejects_sources_outside_the_deliberately_small_origin_policy() {
        for src in ["//outside.test/main.js", "http://example.test/main.js", "https://example.test:444/main.js"] {
            let html = alloc::format!("<script type=module src='{src}'></script>");
            assert_eq!(discover(&html, PAGE), Err(Error::CrossOrigin), "{src}");
        }
        for src in ["", "#fragment", "data:text/javascript,x", "https://example.test:bad/x", "https://u@example.test/x", "//", "\\outside.test\\main.js"] {
            let html = alloc::format!("<script type=module src='{src}'></script>");
            assert_eq!(discover(&html, PAGE), Err(Error::InvalidSource), "{src}");
        }
        assert!(discover("<script type=module src='HTTPS://EXAMPLE.TEST:443/x'></script>", PAGE).is_ok());
        assert_eq!(discover("", "https://example.test:invalid"), Err(Error::InvalidDocumentUrl));
    }

    #[test]
    fn limits_and_unsupported_base_fail_without_partial_entries() {
        assert_eq!(discover(&" ".repeat(MAX_DOCUMENT + 1), PAGE), Err(Error::DocumentTooLarge));
        assert_eq!(discover(&"<script type=module></script>".repeat(MAX_ENTRIES + 1), PAGE), Err(Error::TooManyEntries));
        let html = alloc::format!("<script type=module>{}</script>", " ".repeat(MAX_INLINE_BYTES + 1));
        assert_eq!(discover(&html, PAGE), Err(Error::InlineBudget));
        assert_eq!(discover("<script type=module src=x></script><base href=/else/>", PAGE), Err(Error::UnsupportedBase));
        assert_eq!(discover("<script type=module>export const x=1;", PAGE), Err(Error::UnclosedModule));
        assert_eq!(discover("<script type=module>x</script ", PAGE), Err(Error::UnclosedModule));
        assert_eq!(discover("<script type=module/>ignored</script>", PAGE), Ok(Vec::new()));
        assert_eq!(discover("<script type=module />export const x=1;</script>", PAGE),
                   Ok(alloc::vec![Entry::Inline(String::from("export const x=1;"))]));
    }
}
