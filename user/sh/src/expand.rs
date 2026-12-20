// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Word expansion: quotes, $var, ${...}, $(...), `...`, $((...)), ~, field splitting, globbing.
//! The rules are those of the plum shell in the kernel (src/userspace/plum/exec.rs).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::{abspath, sh, var_get, var_set};

struct Fields {
    fields: Vec<(String, String, bool)>, // (value, glob pattern, has unquoted glob)
    cur: String,
    pat: String,
    glob: bool,
    started: bool,
}

impl Fields {
    fn new() -> Self {
        Fields { fields: Vec::new(), cur: String::new(), pat: String::new(), glob: false, started: false }
    }
    fn lit(&mut self, c: char) {
        self.cur.push(c);
        if c == '*' || c == '?' || c == '[' {
            self.glob = true;
            self.pat.push(c);
        } else {
            if c == ']' || c == '\\' {
                self.pat.push('\\');
            }
            self.pat.push(c);
        }
        self.started = true;
    }
    fn quoted(&mut self, s: &str) {
        for c in s.chars() {
            self.cur.push(c);
            if matches!(c, '*' | '?' | '[' | ']' | '\\') {
                self.pat.push('\\');
            }
            self.pat.push(c);
        }
        self.started = true;
    }
    fn split(&mut self, s: &str) {
        for c in s.chars() {
            if c == ' ' || c == '\t' || c == '\n' {
                self.finish(false);
            } else {
                let mut b = [0u8; 4];
                self.quoted(c.encode_utf8(&mut b));
            }
        }
    }
    fn finish(&mut self, force: bool) {
        if self.started || force {
            let cur = core::mem::take(&mut self.cur);
            let pat = core::mem::take(&mut self.pat);
            self.fields.push((cur, pat, self.glob));
        }
        self.glob = false;
        self.started = false;
    }
}

fn find_close(chars: &[char], mut i: usize, open: char, close: char) -> Option<usize> {
    let mut depth = 1;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' {
            i += 2;
            continue;
        }
        if c == '\'' {
            i += 1;
            while i < chars.len() && chars[i] != '\'' {
                i += 1;
            }
        } else if c == '"' {
            i += 1;
            while i < chars.len() && chars[i] != '"' {
                if chars[i] == '\\' {
                    i += 1;
                }
                i += 1;
            }
        } else if c == open {
            depth += 1;
        } else if c == close {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

pub fn var_lookup(name: &str) -> Option<String> {
    if let Ok(n) = name.parse::<usize>() {
        if n == 0 {
            return Some(sh().script_name.clone());
        }
        return sh().positional.get(n - 1).cloned();
    }
    match name {
        "#" => Some(format!("{}", sh().positional.len())),
        "?" => Some(format!("{}", sh().last_exit)),
        "$" => Some(format!("{}", liboos::getpid())),
        "!" => Some(format!("{}", sh().last_bg)),
        "@" | "*" => Some(sh().positional.join(" ")),
        _ => var_get(name),
    }
}

fn expand_brace(inner: &str) -> Result<String, String> {
    if let Some(name) = inner.strip_prefix('#') {
        if !name.is_empty() {
            return Ok(format!("{}", var_lookup(name).unwrap_or_default().chars().count()));
        }
    }
    let b = inner.as_bytes();
    let mut i = 0;
    while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
        i += 1;
    }
    if i == 0 && !b.is_empty() && matches!(b[0], b'?' | b'#' | b'@' | b'*' | b'$' | b'!') {
        i = 1;
    }
    let name = &inner[..i];
    if name.is_empty() {
        return Err(format!("${{{}}}: bad substitution", inner));
    }
    let rest = &inner[i..];
    let val = var_lookup(name);
    if rest.is_empty() {
        return Ok(val.unwrap_or_default());
    }
    let (op, word) = if rest.starts_with(":-")
        || rest.starts_with(":=")
        || rest.starts_with(":+")
        || rest.starts_with(":?")
        || rest.starts_with("##")
        || rest.starts_with("%%")
    {
        (&rest[..2], &rest[2..])
    } else {
        (&rest[..1], &rest[1..])
    };
    let set_nonempty = val.as_ref().map(|v| !v.is_empty()).unwrap_or(false);
    let is_set = val.is_some();
    match op {
        ":-" => if set_nonempty { Ok(val.unwrap()) } else { expand_string(word) },
        "-" => if is_set { Ok(val.unwrap()) } else { expand_string(word) },
        ":=" | "=" => {
            if (op == ":=" && set_nonempty) || (op == "=" && is_set) {
                Ok(val.unwrap())
            } else {
                let w = expand_string(word)?;
                var_set(name, &w);
                Ok(w)
            }
        }
        ":+" => if set_nonempty { expand_string(word) } else { Ok(String::new()) },
        "+" => if is_set { expand_string(word) } else { Ok(String::new()) },
        ":?" | "?" => {
            if set_nonempty || (op == "?" && is_set) {
                Ok(val.unwrap())
            } else {
                let msg = expand_string(word)?;
                Err(format!("{}: {}", name, if msg.is_empty() { String::from("parameter null or not set") } else { msg }))
            }
        }
        "#" | "##" | "%" | "%%" => {
            let v = val.unwrap_or_default();
            let pat = expand_pattern(word)?;
            let mut cuts: Vec<usize> = v.char_indices().map(|(i, _)| i).collect();
            cuts.push(v.len());
            Ok(match op {
                "#" => cuts.iter().find(|&&c| glob_match(&pat, &v[..c])).map(|&c| String::from(&v[c..])).unwrap_or(v.clone()),
                "##" => cuts.iter().rev().find(|&&c| glob_match(&pat, &v[..c])).map(|&c| String::from(&v[c..])).unwrap_or(v.clone()),
                "%" => cuts.iter().rev().find(|&&c| glob_match(&pat, &v[c..])).map(|&c| String::from(&v[..c])).unwrap_or(v.clone()),
                _ => cuts.iter().find(|&&c| glob_match(&pat, &v[c..])).map(|&c| String::from(&v[..c])).unwrap_or(v.clone()),
            })
        }
        _ => Err(format!("${{{}}}: bad substitution", inner)),
    }
}

fn expand_core(word: &str, split: bool) -> Result<Fields, String> {
    let chars: Vec<char> = word.chars().collect();
    let mut f = Fields::new();
    let mut i = 0usize;
    let mut in_dq = false;

    if !chars.is_empty() && chars[0] == '~' && (chars.len() == 1 || chars[1] == '/') {
        let home = var_get("HOME").unwrap_or_else(|| String::from("/"));
        f.quoted(&home);
        i = 1;
    }

    while i < chars.len() {
        let c = chars[i];
        if in_dq {
            match c {
                '"' => {
                    in_dq = false;
                    f.started = true;
                    i += 1;
                }
                '\\' => {
                    if i + 1 < chars.len() && matches!(chars[i + 1], '$' | '`' | '"' | '\\' | '\n') {
                        let mut b = [0u8; 4];
                        f.quoted(chars[i + 1].encode_utf8(&mut b));
                        i += 2;
                    } else {
                        f.quoted("\\");
                        i += 1;
                    }
                }
                '$' | '`' => {
                    let (val, adv, is_at) = expand_dollar(&chars, i)?;
                    if is_at && split {
                        let params = sh().positional.clone();
                        for (k, p) in params.iter().enumerate() {
                            f.quoted(p);
                            if k + 1 < params.len() {
                                f.finish(true);
                            }
                        }
                    } else {
                        f.quoted(&val);
                    }
                    i += adv;
                }
                _ => {
                    let mut b = [0u8; 4];
                    f.quoted(c.encode_utf8(&mut b));
                    i += 1;
                }
            }
            continue;
        }
        match c {
            '\'' => {
                let mut j = i + 1;
                let mut s = String::new();
                while j < chars.len() && chars[j] != '\'' {
                    s.push(chars[j]);
                    j += 1;
                }
                f.quoted(&s);
                i = j + 1;
            }
            '"' => {
                in_dq = true;
                f.started = true;
                i += 1;
            }
            '\\' => {
                if i + 1 < chars.len() {
                    let mut b = [0u8; 4];
                    f.quoted(chars[i + 1].encode_utf8(&mut b));
                    i += 2;
                } else {
                    i += 1;
                }
            }
            '$' | '`' => {
                let (val, adv, _) = expand_dollar(&chars, i)?;
                if adv == 1 && c == '$' {
                    f.lit('$');
                } else if split {
                    f.split(&val);
                } else {
                    f.quoted(&val);
                }
                i += adv;
            }
            _ => {
                f.lit(c);
                i += 1;
            }
        }
    }
    Ok(f)
}

fn expand_dollar(chars: &[char], i: usize) -> Result<(String, usize, bool), String> {
    if chars[i] == '`' {
        let mut j = i + 1;
        let mut code = String::new();
        while j < chars.len() && chars[j] != '`' {
            if chars[j] == '\\' && j + 1 < chars.len() && matches!(chars[j + 1], '`' | '\\' | '$') {
                code.push(chars[j + 1]);
                j += 2;
                continue;
            }
            code.push(chars[j]);
            j += 1;
        }
        return Ok((crate::exec::command_subst(&code)?, j + 1 - i, false));
    }
    if i + 1 >= chars.len() {
        return Ok((String::from("$"), 1, false));
    }
    let n = chars[i + 1];
    if n == '(' {
        if i + 2 < chars.len() && chars[i + 2] == '(' {
            if let Some(end) = find_close(chars, i + 3, '(', ')') {
                if end + 1 < chars.len() && chars[end + 1] == ')' {
                    let expr: String = chars[i + 3..end].iter().collect();
                    let expr = expand_string(&expr)?;
                    let v = crate::plum::arith::eval(&expr).map_err(|e| format!("$(({})): {}", expr.trim(), e))?;
                    return Ok((format!("{}", v), end + 2 - i, false));
                }
            }
        }
        let end = find_close(chars, i + 2, '(', ')').ok_or_else(|| String::from("unterminated $("))?;
        let code: String = chars[i + 2..end].iter().collect();
        return Ok((crate::exec::command_subst(&code)?, end + 1 - i, false));
    }
    if n == '{' {
        let mut j = i + 2;
        while j < chars.len() && chars[j] != '}' {
            j += 1;
        }
        if j >= chars.len() {
            return Err(String::from("unterminated ${"));
        }
        let inner: String = chars[i + 2..j].iter().collect();
        return Ok((expand_brace(&inner)?, j + 1 - i, false));
    }
    if n == '@' {
        return Ok((sh().positional.join(" "), 2, true));
    }
    if matches!(n, '?' | '#' | '*' | '$' | '!') {
        let mut b = [0u8; 4];
        return Ok((var_lookup(n.encode_utf8(&mut b)).unwrap_or_default(), 2, false));
    }
    if n.is_ascii_digit() {
        let mut b = [0u8; 4];
        return Ok((var_lookup(n.encode_utf8(&mut b)).unwrap_or_default(), 2, false));
    }
    if n.is_ascii_alphabetic() || n == '_' {
        let mut j = i + 1;
        while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
            j += 1;
        }
        let name: String = chars[i + 1..j].iter().collect();
        return Ok((var_get(&name).unwrap_or_default(), j - i, false));
    }
    Ok((String::from("$"), 1, false))
}

/// Expand a word into fields (split and glob), for command arguments.
pub fn expand_fields(word: &str) -> Result<Vec<String>, String> {
    let mut f = expand_core(word, true)?;
    f.finish(false);
    let mut out = Vec::new();
    for (val, pat, has_glob) in f.fields {
        if has_glob {
            let m = glob_expand(&pat);
            if m.is_empty() {
                out.push(val);
            } else {
                out.extend(m);
            }
        } else {
            out.push(val);
        }
    }
    Ok(out)
}

/// Expand a word to one string (no splitting, no globbing).
pub fn expand_string(word: &str) -> Result<String, String> {
    let f = expand_core(word, false)?;
    let mut s = String::new();
    for (v, _, _) in &f.fields {
        if !s.is_empty() {
            s.push(' ');
        }
        s.push_str(v);
    }
    if !f.cur.is_empty() {
        if !s.is_empty() && !f.fields.is_empty() {
            s.push(' ');
        }
        s.push_str(&f.cur);
    }
    Ok(s)
}

/// Expand a word to a glob pattern (quoted characters escaped), for `case`.
pub fn expand_pattern(word: &str) -> Result<String, String> {
    let mut f = expand_core(word, false)?;
    f.finish(false);
    let mut s = String::new();
    for (_, p, _) in &f.fields {
        s.push_str(p);
    }
    Ok(s)
}

// ─── Globbing ───────────────────────────────────────────────────────────────

pub fn glob_match(pat: &str, name: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let n: Vec<char> = name.chars().collect();
    glob_rec(&p, &n)
}

fn glob_rec(p: &[char], n: &[char]) -> bool {
    let (mut pi, mut ni) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ni < n.len() {
        if pi < p.len() {
            match p[pi] {
                '*' => {
                    star = Some((pi, ni));
                    pi += 1;
                    continue;
                }
                '?' => {
                    pi += 1;
                    ni += 1;
                    continue;
                }
                '[' => {
                    if let Some((matched, len)) = class_match(&p[pi..], n[ni]) {
                        if matched {
                            pi += len;
                            ni += 1;
                            continue;
                        }
                    } else if n[ni] == '[' {
                        pi += 1;
                        ni += 1;
                        continue;
                    }
                }
                '\\' if pi + 1 < p.len() => {
                    if p[pi + 1] == n[ni] {
                        pi += 2;
                        ni += 1;
                        continue;
                    }
                }
                c => {
                    if c == n[ni] {
                        pi += 1;
                        ni += 1;
                        continue;
                    }
                }
            }
        }
        if let Some((sp, sn)) = star {
            pi = sp + 1;
            ni = sn + 1;
            star = Some((sp, sn + 1));
            continue;
        }
        return false;
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn class_match(p: &[char], c: char) -> Option<(bool, usize)> {
    let mut i = 1;
    let negate = i < p.len() && (p[i] == '!' || p[i] == '^');
    if negate {
        i += 1;
    }
    let mut matched = false;
    let mut first = true;
    while i < p.len() {
        if p[i] == ']' && !first {
            return Some((matched != negate, i + 1));
        }
        first = false;
        let lo = if p[i] == '\\' && i + 1 < p.len() {
            i += 1;
            p[i]
        } else {
            p[i]
        };
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            let hi = p[i + 2];
            if lo <= c && c <= hi {
                matched = true;
            }
            i += 3;
        } else {
            if lo == c {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

fn has_glob_chars(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' => {
                i += 2;
                continue;
            }
            b'*' | b'?' | b'[' => return true,
            _ => {}
        }
        i += 1;
    }
    false
}

fn unescape(s: &str) -> String {
    let mut out = String::new();
    let mut esc = false;
    for c in s.chars() {
        if esc {
            out.push(c);
            esc = false;
        } else if c == '\\' {
            esc = true;
        } else {
            out.push(c);
        }
    }
    out
}

fn glob_expand(pat: &str) -> Vec<String> {
    let absolute = pat.starts_with('/');
    let comps: Vec<&str> = pat.split('/').filter(|c| !c.is_empty()).collect();
    let mut cur: Vec<(String, String)> = if absolute {
        alloc::vec![(String::new(), String::new())]
    } else {
        let cwd = var_get("PWD").unwrap_or_else(|| String::from("/"));
        alloc::vec![(String::new(), if cwd == "/" { String::new() } else { cwd })]
    };
    for (ci, comp) in comps.iter().enumerate() {
        let last = ci + 1 == comps.len();
        let mut next = Vec::new();
        for (disp, abs) in &cur {
            let dir = if abs.is_empty() { String::from("/") } else { abs.clone() };
            if has_glob_chars(comp) {
                if let Some(entries) = liboos::fs::read_dir(&dir) {
                    let mut names: Vec<(String, bool)> = entries.iter().map(|e| (e.name.clone(), e.is_dir)).collect();
                    names.sort();
                    for (name, is_dir) in names {
                        if name.starts_with('.') && !comp.starts_with('.') {
                            continue;
                        }
                        if !last && !is_dir {
                            continue;
                        }
                        if glob_match(comp, &name) {
                            next.push((join_disp(disp, &name, absolute), format!("{}/{}", abs, name)));
                        }
                    }
                }
            } else {
                let name = unescape(comp);
                let a = format!("{}/{}", abs, name);
                if comp == &"." || comp == &".." || liboos::fs::stat(&a).is_some() {
                    let a = if comp == &".." || comp == &"." { abspath(&a) } else { a };
                    next.push((join_disp(disp, &name, absolute), if a == "/" { String::new() } else { a }));
                }
            }
        }
        cur = next;
        if cur.is_empty() {
            break;
        }
    }
    cur.into_iter().map(|(d, _)| d).collect()
}

fn join_disp(disp: &str, name: &str, absolute: bool) -> String {
    if disp.is_empty() {
        if absolute { format!("/{}", name) } else { String::from(name) }
    } else {
        format!("{}/{}", disp, name)
    }
}
