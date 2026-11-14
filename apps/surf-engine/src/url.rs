// SPDX-License-Identifier: AGPL-3.0-only
//! URL parsing, resolution and form encoding.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    /// Lower case, without the colon: `http`, `https`, `about`, `mailto`, ...
    pub scheme: String,
    /// Lower case host. Empty for URLs without an authority (`about:blank`).
    pub host: String,
    pub port: Option<u16>,
    /// Path (starts with `/` for hierarchical URLs) or the opaque part of `about:`, `mailto:`, ...
    pub path: String,
    /// Query without `?`.
    pub query: Option<String>,
    /// Fragment without `#`.
    pub fragment: Option<String>,
}

fn is_scheme_char(c: char) -> bool { c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.' }

/// Percent-encode what a URL may not contain (space, controls, non-ASCII, `"<>\^`{|}`).
/// Existing `%XX` escapes are kept.
pub fn fix_chars(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        let bad = b <= 0x20 || b >= 0x7F || matches!(b, b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}');
        if bad {
            out.push('%');
            out.push(hex(b >> 4));
            out.push(hex(b & 15));
        } else {
            out.push(b as char);
        }
    }
    out
}

fn hex(n: u8) -> char { (if n < 10 { b'0' + n } else { b'A' + n - 10 }) as char }

/// `application/x-www-form-urlencoded` encoding of one name or value.
pub fn form_encode(s: &str) -> String {
    let mut out = String::new();
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'*' => out.push(b as char),
            b' ' => out.push('+'),
            _ => {
                out.push('%');
                out.push(hex(b >> 4));
                out.push(hex(b & 15));
            }
        }
    }
    out
}

/// Remove `.` and `..` segments from an absolute path.
fn remove_dots(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let segs: Vec<&str> = path.split('/').collect();
    let n = segs.len();
    for (i, s) in segs.iter().enumerate() {
        match *s {
            "." => { if i + 1 == n { out.push(""); } }
            ".." => {
                if out.len() > 1 { out.pop(); }
                if i + 1 == n { out.push(""); }
            }
            _ => out.push(s),
        }
    }
    let r = out.join("/");
    if r.starts_with('/') { r } else { format!("/{}", r) }
}

impl Url {
    /// Parse an absolute URL. Returns `None` if there is no scheme.
    pub fn parse(input: &str) -> Option<Url> {
        let s = input.trim();
        let colon = s.find(':')?;
        let scheme = &s[..colon];
        if scheme.is_empty() || !scheme.chars().next()?.is_ascii_alphabetic() || !scheme.chars().all(is_scheme_char) {
            return None;
        }
        let scheme = scheme.to_ascii_lowercase();
        let rest = &s[colon + 1..];
        let (rest, fragment) = match rest.find('#') {
            Some(i) => (&rest[..i], Some(fix_chars(&rest[i + 1..]))),
            None => (rest, None),
        };
        if let Some(auth_rest) = rest.strip_prefix("//") {
            let end = auth_rest.find(|c| c == '/' || c == '?').unwrap_or(auth_rest.len());
            let mut auth = &auth_rest[..end];
            let tail = &auth_rest[end..];
            if let Some(at) = auth.rfind('@') { auth = &auth[at + 1..]; }
            let (host, port) = match auth.rfind(':') {
                Some(i) if !auth.ends_with(']') => (&auth[..i], auth[i + 1..].parse::<u16>().ok()),
                _ => (auth, None),
            };
            let (path, query) = match tail.find('?') {
                Some(i) => (&tail[..i], Some(fix_chars(&tail[i + 1..]))),
                None => (tail, None),
            };
            let path = if path.is_empty() { String::from("/") } else { remove_dots(&fix_chars(path)) };
            let default = match scheme.as_str() { "http" => Some(80), "https" => Some(443), _ => None };
            let port = if port == default { None } else { port };
            Some(Url { scheme, host: host.to_ascii_lowercase(), port, path, query, fragment })
        } else {
            let (path, query) = match rest.find('?') {
                Some(i) => (&rest[..i], Some(String::from(&rest[i + 1..]))),
                None => (rest, None),
            };
            Some(Url { scheme, host: String::new(), port: None, path: String::from(path), query, fragment })
        }
    }

    pub fn is_http(&self) -> bool { self.scheme == "http" || self.scheme == "https" }

    /// Resolve `reference` (absolute, `//host/x`, `/x`, `x`, `?q`, `#f`, `../x`) against `self`.
    pub fn resolve(&self, reference: &str) -> Option<Url> {
        let r = reference.trim();
        if r.is_empty() {
            return Some(Url { fragment: None, ..self.clone() });
        }
        if let Some(u) = Url::parse(r) {
            // "foo:bar" with a scheme-like prefix is absolute; "localhost:8080/x" is rare, ignore.
            return Some(u);
        }
        if !self.is_http() { return None; }
        if let Some(frag) = r.strip_prefix('#') {
            return Some(Url { fragment: Some(fix_chars(frag)), ..self.clone() });
        }
        if r.starts_with("//") {
            return Url::parse(&format!("{}:{}", self.scheme, r));
        }
        let (r, fragment) = match r.find('#') {
            Some(i) => (&r[..i], Some(fix_chars(&r[i + 1..]))),
            None => (r, None),
        };
        let (rpath, rquery) = match r.find('?') {
            Some(i) => (&r[..i], Some(fix_chars(&r[i + 1..]))),
            None => (r, None),
        };
        let mut u = self.clone();
        u.fragment = fragment;
        if rpath.is_empty() {
            if rquery.is_some() { u.query = rquery; }
            return Some(u);
        }
        let rpath = fix_chars(rpath);
        let merged = if rpath.starts_with('/') {
            rpath
        } else {
            let dir = match self.path.rfind('/') { Some(i) => &self.path[..=i], None => "/" };
            format!("{}{}", dir, rpath)
        };
        u.path = remove_dots(&merged);
        u.query = rquery;
        Some(u)
    }

    /// `scheme://host[:port]/path?query#fragment`.
    pub fn to_string(&self) -> String {
        let mut s = self.without_fragment();
        if let Some(f) = &self.fragment {
            s.push('#');
            s.push_str(f);
        }
        s
    }

    pub fn without_fragment(&self) -> String {
        let mut s = String::new();
        s.push_str(&self.scheme);
        s.push(':');
        if !self.host.is_empty() {
            s.push_str("//");
            s.push_str(&self.host);
            if let Some(p) = self.port {
                s.push(':');
                s.push_str(&format!("{}", p));
            }
        }
        s.push_str(&self.path);
        if let Some(q) = &self.query {
            s.push('?');
            s.push_str(q);
        }
        s
    }
}

/// Turn what a person typed in the address bar into a URL.
/// `example.com/x` becomes `https://example.com/x`; text with spaces or no dot is a search
/// (`search_template` has `%s` where the encoded query goes).
pub fn from_address_input(input: &str, search_template: &str) -> String {
    let s = input.trim();
    if s.is_empty() { return String::new(); }
    if let Some(u) = Url::parse(s) {
        if u.is_http() || u.scheme == "about" { return u.to_string(); }
        if s.contains("://") { return String::from(s); }
    }
    let host_part = s.split(|c| c == '/' || c == '?' || c == '#').next().unwrap_or("");
    let looks_host = !s.contains(' ') && (host_part.contains('.') || host_part.starts_with("localhost") || host_part.contains(':'));
    if looks_host {
        return Url::parse(&format!("https://{}", s)).map(|u| u.to_string()).unwrap_or_else(|| String::from(s));
    }
    search_template.replace("%s", &form_encode(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_basic() {
        let u = Url::parse("HTTP://Example.COM:80/a/b?x=1#top").unwrap();
        assert_eq!(u.scheme, "http");
        assert_eq!(u.host, "example.com");
        assert_eq!(u.port, None);
        assert_eq!(u.path, "/a/b");
        assert_eq!(u.query.as_deref(), Some("x=1"));
        assert_eq!(u.fragment.as_deref(), Some("top"));
        assert_eq!(u.to_string(), "http://example.com/a/b?x=1#top");
    }

    #[test]
    fn parse_no_path_and_port() {
        let u = Url::parse("https://host:8443").unwrap();
        assert_eq!(u.path, "/");
        assert_eq!(u.port, Some(8443));
        assert_eq!(u.to_string(), "https://host:8443/");
        assert!(Url::parse("no scheme").is_none());
        assert_eq!(Url::parse("about:blank").unwrap().path, "blank");
    }

    #[test]
    fn resolve_relative() {
        let b = Url::parse("http://a.org/dir/sub/page.html?q=1#f").unwrap();
        assert_eq!(b.resolve("other.html").unwrap().to_string(), "http://a.org/dir/sub/other.html");
        assert_eq!(b.resolve("../up.html").unwrap().to_string(), "http://a.org/dir/up.html");
        assert_eq!(b.resolve("../../../x").unwrap().to_string(), "http://a.org/x");
        assert_eq!(b.resolve("/root").unwrap().to_string(), "http://a.org/root");
        assert_eq!(b.resolve("//cdn.org/s.js").unwrap().to_string(), "http://cdn.org/s.js");
        assert_eq!(b.resolve("?z=2").unwrap().to_string(), "http://a.org/dir/sub/page.html?z=2");
        assert_eq!(b.resolve("#sec").unwrap().to_string(), "http://a.org/dir/sub/page.html?q=1#sec");
        assert_eq!(b.resolve("https://x.org/").unwrap().to_string(), "https://x.org/");
        assert_eq!(b.resolve("./a/./b/../c").unwrap().to_string(), "http://a.org/dir/sub/a/c");
    }

    #[test]
    fn spaces_are_escaped() {
        let u = Url::parse("http://a.org/a b/ü").unwrap();
        assert_eq!(u.path, "/a%20b/%C3%BC");
    }

    #[test]
    fn form_encoding() {
        assert_eq!(form_encode("a b&c=d/é"), "a+b%26c%3Dd%2F%C3%A9");
    }

    #[test]
    fn address_input() {
        let s = "https://duckduckgo.com/html/?q=%s";
        assert_eq!(from_address_input("example.com", s), "https://example.com/");
        assert_eq!(from_address_input("http://example.com/x", s), "http://example.com/x");
        assert_eq!(from_address_input("rust no_std", s), "https://duckduckgo.com/html/?q=rust+no_std");
        assert_eq!(from_address_input("localhost:8080/a", s), "https://localhost:8080/a");
    }
}
