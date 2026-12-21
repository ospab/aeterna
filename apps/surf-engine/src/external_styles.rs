// SPDX-License-Identifier: AGPL-3.0-only
//! A bounded stylesheet plan. It does not fetch or apply any resources.
//! The caller must establish authenticated HTTPS through a trusted transport;
//! a URL with an HTTPS scheme is not proof of authentication.

use alloc::string::String;
use alloc::vec::Vec;

use crate::browser::Response;
use crate::html::{tokenize, Token};
use crate::module_discovery::{resolve, trusted_document_url, MAX_DOCUMENT};
use crate::Url;

pub const MAX_SHEETS: usize = 4;
pub const MAX_STYLESHEET: usize = 64 * 1024;
pub const MAX_TOTAL: usize = 128 * 1024;
const MAX_INLINE: usize = 64 * 1024;
const MAX_SLOTS: usize = 96;
const MAX_INERT_DEPTH: usize = 32;

#[derive(Debug, PartialEq, Eq)]
pub enum Source {
    Inline(String),
    External(Url),
    Skip,
}

fn secure(raw: &str) -> Option<Url> {
    let url = trusted_document_url(raw).ok()?;
    (url.scheme == "https").then_some(url)
}

fn kind(value: &str) -> &str { value.split(';').next().unwrap_or("").trim() }

fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme == "https" && b.scheme == "https" && a.host == b.host && a.port == b.port
}

/// Eligibility metadata on the trusted transport path. An enforced CSP
/// header is represented by a suppression token until Surf implements CSP.
pub fn eligible_html(response: &Response) -> bool {
    response.status == 200
        && !response.truncated
        && kind(&response.content_type).eq_ignore_ascii_case("text/html")
        && !response.content_type.split(';').skip(1)
            .any(|part| part.trim().eq_ignore_ascii_case("surf-no-external-style"))
        && secure(&response.final_url).is_some()
}

fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attrs.iter().find(|(key, _)| key == name).map(|(_, val)| val.as_str())
}

fn media(attrs: &[(String, String)]) -> bool {
    let rule = attr(attrs, "media").unwrap_or("").trim();
    rule.is_empty() || rule.eq_ignore_ascii_case("all") || rule.eq_ignore_ascii_case("screen")
}

fn inert(tag: &str) -> bool {
    matches!(tag, "template" | "noscript" | "svg" | "math" | "iframe" | "xmp" | "noembed" | "noframes")
}

/// Build a plan in source order. Equivalent linked URLs are downloaded once,
/// at their last occurrence. Documents outside the supported conservative
/// subset keep their existing inline styles and receive no external plan.
pub fn plan(html: &str, final_url: &str) -> Option<Vec<Source>> {
    if html.len() > MAX_DOCUMENT { return None; }
    let base = secure(final_url)?;
    let mut inert_stack = Vec::new();
    let mut sources = Vec::new();
    let mut inline_active = false;
    let mut inline_bytes = 0usize;
    let mut linked = 0;
    for token in tokenize(html) {
        match token {
            Token::Start { tag, attrs, self_closing } => {
                if inert(&tag) {
                    if self_closing && matches!(tag.as_str(), "svg" | "math") { continue; }
                    if inert_stack.len() == MAX_INERT_DEPTH { return None; }
                    inert_stack.push(tag);
                    continue;
                }
                if !inert_stack.is_empty() { continue; }
                match tag.as_str() {
                    "base" if attr(&attrs, "href").is_some() => return None,
                    "meta" if attr(&attrs, "http-equiv").is_some_and(|v|
                        v.trim().eq_ignore_ascii_case("content-security-policy")) => return None,
                    "style" => {
                        // The current HTML parser includes all non-print
                        // inline CSS. Don't rebuild that cascade from a
                        // narrower media interpretation.
                        let rule = attr(&attrs, "media").unwrap_or("").trim();
                        if rule.eq_ignore_ascii_case("print") { inline_active = false; }
                        else if media(&attrs) { inline_active = true; }
                        else { return None; }
                    }
                    "link" if media(&attrs)
                        && attr(&attrs, "rel").is_some_and(|v| v.trim().eq_ignore_ascii_case("stylesheet"))
                        && attr(&attrs, "type").is_none_or(|v| v.trim().eq_ignore_ascii_case("text/css"))
                        && ["disabled", "title", "integrity"].iter().all(|n| attr(&attrs, n).is_none()) =>
                    {
                        let Some(reference) = attr(&attrs, "href") else { continue; };
                        let Ok(mut url) = resolve(&base, reference) else { continue; };
                        url.fragment = None;
                        if let Some(i) = sources.iter().position(|v| matches!(v, Source::External(u) if *u == url)) {
                            sources[i] = Source::Skip;
                        } else {
                            if linked == MAX_SHEETS { continue; }
                            linked += 1;
                        }
                        sources.push(Source::External(url));
                    }
                    _ => {}
                }
            }
            Token::End(tag) => {
                if inert_stack.last() == Some(&tag) { inert_stack.pop(); }
                if tag == "style" { inline_active = false; }
            }
            Token::Text(body) if inline_active && inert_stack.is_empty() => {
                inline_bytes = inline_bytes.checked_add(body.len())?;
                if inline_bytes > MAX_INLINE { return None; }
                sources.push(Source::Inline(body));
            }
            _ => {}
        }
        if sources.len() > MAX_SLOTS { return None; }
    }
    (linked > 0).then_some(sources)
}

/// A response can be parsed as stylesheet text only after this check. The
/// transport must also constrain each redirect *before* opening its connection.
pub fn accepted(response: &Response, requested: &Url, remaining: usize) -> bool {
    response.status == 200
        && !response.truncated
        && response.body.len() <= remaining.min(MAX_STYLESHEET)
        && kind(&response.content_type).eq_ignore_ascii_case("text/css")
        && secure(&response.final_url).is_some_and(|final_url| same_origin(requested, &final_url))
        && !response.body.contains(&0)
        && core::str::from_utf8(&response.body).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    const PAGE: &str = "https://example.test/dir/page";

    #[test]
    fn limits_sources_to_https_origin_and_preserves_cascade_order() {
        let sources = plan(concat!(
            "<style>p{color:red}</style>",
            "<link rel=stylesheet href='//example.test:443/good.css'>",
            "<link rel=stylesheet href='https://example.test:444/other.css'>",
            "<link rel=stylesheet href='https://user@example.test/credentials.css'>",
            "<link rel=stylesheet href='http://example.test/plain.css'>",
            "<template><link rel=stylesheet href=/inert.css></template>",
            "<style>p{color:green}</style>",
            "<link rel=stylesheet href='/good.css#duplicate'>",
        ), PAGE).unwrap();
        assert!(matches!(&sources[..], [Source::Inline(_), Source::Skip, Source::Inline(_), Source::External(url)]
            if url.without_fragment() == "https://example.test/good.css"));
    }

    #[test]
    fn csp_base_malformed_documents_and_budget_fail_closed() {
        let link = "<link rel=stylesheet href=/a.css>";
        assert!(plan(link, "http://example.test/").is_none());
        assert!(plan(&alloc::format!("{link}<base href=/other/>"), PAGE).is_none());
        assert!(plan(&alloc::format!("{link}<meta http-equiv=Content-Security-Policy content='style-src none'>"), PAGE).is_none());
        assert!(plan(&alloc::format!("{link}<style media='(min-width: 40em)'>p{{color:blue}}</style>"), PAGE).is_none());
        assert!(plan(&link.repeat(MAX_SLOTS + 1), PAGE).is_none());
        let mut r = Response { status: 200, content_type: "text/html;charset=utf-8".into(),
            final_url: PAGE.into(), ..Response::default() };
        assert!(eligible_html(&r));
        r.content_type.push_str("; surf-no-external-style");
        assert!(!eligible_html(&r));
    }

    #[test]
    fn rejects_wrong_mime_origin_body_and_truncation() {
        let u = secure("https://example.test/a.css").unwrap();
        let mut r = Response { status: 200, content_type: "text/css;charset=utf-8".into(),
            final_url: "https://example.test:443/b.css".into(),
            body: b"p{color:green}".to_vec(), truncated: false };
        assert!(accepted(&r, &u, MAX_TOTAL));
        assert!(!accepted(&r, &u, r.body.len() - 1));
        r.final_url = "https://example.test:444/b.css".into();
        assert!(!accepted(&r, &u, MAX_TOTAL));
        r.final_url = "https://example.test/b.css".into();
        r.content_type = "text/plain".into();
        assert!(!accepted(&r, &u, MAX_TOTAL));
        r.content_type = "text/css".into();
        r.truncated = true;
        assert!(!accepted(&r, &u, MAX_TOTAL));
        r.truncated = false;
        r.body.push(0);
        assert!(!accepted(&r, &u, MAX_TOTAL));
    }
}
