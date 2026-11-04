// SPDX-License-Identifier: AGPL-3.0-only
//! Surf URL parser and resolver (`no_std + alloc`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub query: Option<String>,
    pub fragment: Option<String>,
}

impl Url {
    /// Parse raw URL string into structured `Url`.
    pub fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Url {
                scheme: String::from("about"),
                host: String::new(),
                port: 0,
                path: String::from("home"),
                query: None,
                fragment: None,
            };
        }

        // Special scheme shortcuts: about:home, doc://arch
        if let Some(rest) = trimmed.strip_prefix("about:") {
            return Url {
                scheme: String::from("about"),
                host: String::new(),
                port: 0,
                path: String::from(rest),
                query: None,
                fragment: None,
            };
        }

        let mut remainder = trimmed;
        let mut fragment = None;
        if let Some(pos) = remainder.find('#') {
            fragment = Some(String::from(&remainder[pos + 1..]));
            remainder = &remainder[..pos];
        }

        let mut query = None;
        if let Some(pos) = remainder.find('?') {
            query = Some(String::from(&remainder[pos + 1..]));
            remainder = &remainder[..pos];
        }

        let scheme: String;
        if let Some(pos) = remainder.find("://") {
            scheme = remainder[..pos].to_ascii_lowercase();
            remainder = &remainder[pos + 3..];
        } else if remainder.starts_with('/') {
            // Local file path without scheme
            return Url {
                scheme: String::from("file"),
                host: String::new(),
                port: 0,
                path: String::from(remainder),
                query,
                fragment,
            };
        } else {
            // Default to https if looks like domain name, or doc if looks like command
            if remainder.contains('.') || remainder.contains(':') {
                scheme = String::from("https");
            } else {
                scheme = String::from("doc");
            }
        }

        let (host_port, path_part) = if let Some(slash_idx) = remainder.find('/') {
            (&remainder[..slash_idx], &remainder[slash_idx..])
        } else {
            (remainder, "/")
        };

        let mut host = String::new();
        let default_port = match scheme.as_str() {
            "http" => 80,
            "https" => 443,
            "gemini" => 1965,
            _ => 0,
        };
        let mut port = default_port;

        if !host_port.is_empty() {
            if let Some(colon_idx) = host_port.find(':') {
                host = String::from(&host_port[..colon_idx]);
                if let Ok(p) = host_port[colon_idx + 1..].parse::<u16>() {
                    port = p;
                }
            } else {
                host = String::from(host_port);
            }
        }

        let path = if path_part.is_empty() {
            String::from("/")
        } else {
            String::from(path_part)
        };

        Url {
            scheme,
            host,
            port,
            path,
            query,
            fragment,
        }
    }

    /// Resolve a relative or absolute reference relative to `self`.
    pub fn resolve(&self, target: &str) -> Self {
        let t = target.trim();
        if t.is_empty() {
            return self.clone();
        }

        // Target has its own scheme
        if t.contains("://") || t.starts_with("about:") {
            return Url::parse(t);
        }

        // Protocol-relative //example.com/foo
        if let Some(rest) = t.strip_prefix("//") {
            let full = format!("{}:{}", self.scheme, rest);
            return Url::parse(&full);
        }

        // Hash-only fragment #section
        if let Some(frag) = t.strip_prefix('#') {
            let mut u = self.clone();
            u.fragment = Some(String::from(frag));
            return u;
        }

        // Root-relative /path/to/page
        if t.starts_with('/') {
            let mut u = self.clone();
            u.path = String::from(t);
            u.query = None;
            u.fragment = None;
            return u;
        }

        // Directory-relative subpage.html or ../page.html
        let mut base_dir = match self.path.rfind('/') {
            Some(i) => &self.path[..=i],
            None => "/",
        };
        if base_dir.is_empty() {
            base_dir = "/";
        }

        let combined = format!("{}{}", base_dir, t);
        // Normalize segments
        let mut parts: Vec<&str> = Vec::new();
        for seg in combined.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                parts.pop();
            } else {
                parts.push(seg);
            }
        }

        let mut norm_path = String::from("/");
        for (i, p) in parts.iter().enumerate() {
            norm_path.push_str(p);
            if i + 1 < parts.len() || t.ends_with('/') {
                norm_path.push('/');
            }
        }

        let mut u = self.clone();
        u.path = norm_path;
        u.query = None;
        u.fragment = None;
        u
    }

    /// Convert URL back to readable string for address bar.
    pub fn as_str(&self) -> String {
        if self.scheme == "about" {
            return format!("about:{}", self.path);
        }
        if self.scheme == "file" {
            return format!("file://{}", self.path);
        }
        if self.scheme == "doc" {
            return format!("doc://{}", self.path.trim_start_matches('/'));
        }

        let mut out = format!("{}://{}", self.scheme, self.host);
        let default_port = match self.scheme.as_str() {
            "http" => 80,
            "https" => 443,
            "gemini" => 1965,
            _ => 0,
        };
        if self.port != 0 && self.port != default_port {
            out.push_str(&format!(":{}", self.port));
        }
        out.push_str(&self.path);
        if let Some(ref q) = self.query {
            out.push('?');
            out.push_str(q);
        }
        if let Some(ref f) = self.fragment {
            out.push('#');
            out.push_str(f);
        }
        out
    }
}

impl core::fmt::Display for Url {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}
