// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Text commands: head tail wc sort uniq cut tr grep xargs seq printf yes rev nl env.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::files::opts;
use crate::{abs, eprint, flush, put, puts, read_all, read_fd, read_input};

/// Value of `-n N` or `-N` among the arguments; returns (count, other operands).
fn count_opt(a: &[String], default: usize) -> (usize, Vec<String>) {
    let mut n = default;
    let mut rest = Vec::new();
    let mut i = 0;
    while i < a.len() {
        if a[i] == "-n" && i + 1 < a.len() {
            n = a[i + 1].trim_start_matches('+').parse().unwrap_or(default);
            i += 2;
            continue;
        }
        if let Some(v) = a[i].strip_prefix("-n") {
            if !v.is_empty() {
                n = v.parse().unwrap_or(default);
                i += 1;
                continue;
            }
        }
        if a[i].len() > 1 && a[i].starts_with('-') && a[i][1..].bytes().all(|c| c.is_ascii_digit()) {
            n = a[i][1..].parse().unwrap_or(default);
        } else if a[i] != "--" {
            rest.push(a[i].clone());
        }
        i += 1;
    }
    (n, rest)
}

fn lines_of(data: &[u8]) -> Vec<&[u8]> {
    let mut v: Vec<&[u8]> = data.split(|&b| b == b'\n').collect();
    if v.last().map_or(false, |l| l.is_empty()) {
        v.pop();
    }
    v
}

pub fn head(a: &[String]) -> i32 {
    let (n, files) = count_opt(a, 10);
    let mut st = 0;
    if files.is_empty() {
        // Stream: stop reading as soon as enough lines have come.
        let mut seen = 0;
        let mut buf = alloc::vec![0u8; 4096];
        'outer: loop {
            if seen >= n {
                break;
            }
            let r = liboos::read(0, &mut buf);
            if r <= 0 {
                break;
            }
            for &b in &buf[..r as usize] {
                if seen >= n {
                    break 'outer;
                }
                put(&[b]);
                if b == b'\n' {
                    seen += 1;
                }
            }
            flush();
        }
        return 0;
    }
    for (i, f) in files.iter().enumerate() {
        let d = match read_input("head", f) {
            Some(d) => d,
            None => {
                st = 1;
                continue;
            }
        };
        if files.len() > 1 {
            puts(&format!("{}==> {} <==\n", if i > 0 { "\n" } else { "" }, f));
        }
        for l in lines_of(&d).into_iter().take(n) {
            put(l);
            puts("\n");
        }
    }
    st
}

pub fn tail(a: &[String]) -> i32 {
    let (n, files) = count_opt(a, 10);
    let mut st = 0;
    let inputs: Vec<(String, Vec<u8>)> = if files.is_empty() {
        alloc::vec![(String::from("-"), read_fd(0))]
    } else {
        let mut v = Vec::new();
        for f in &files {
            match read_input("tail", f) {
                Some(d) => v.push((f.clone(), d)),
                None => st = 1,
            }
        }
        v
    };
    let multi = inputs.len() > 1;
    for (i, (f, d)) in inputs.iter().enumerate() {
        if multi {
            puts(&format!("{}==> {} <==\n", if i > 0 { "\n" } else { "" }, f));
        }
        let ls = lines_of(d);
        let from = ls.len().saturating_sub(n);
        for l in &ls[from..] {
            put(l);
            puts("\n");
        }
    }
    st
}

pub fn wc(a: &[String]) -> i32 {
    let (flags, files) = opts(a);
    let (mut l, mut w, mut c) = (flags.contains(&'l'), flags.contains(&'w'), flags.contains(&'c') || flags.contains(&'m'));
    if !l && !w && !c {
        l = true;
        w = true;
        c = true;
    }
    let mut st = 0;
    let mut tot = (0usize, 0usize, 0usize);
    let inputs: Vec<(String, Vec<u8>)> = if files.is_empty() {
        alloc::vec![(String::new(), read_fd(0))]
    } else {
        let mut v = Vec::new();
        for f in &files {
            match read_input("wc", f) {
                Some(d) => v.push((f.clone(), d)),
                None => st = 1,
            }
        }
        v
    };
    let line = |l_: bool, w_: bool, c_: bool, x: (usize, usize, usize), name: &str| {
        let mut s = String::new();
        if l_ {
            s.push_str(&format!("{:>7} ", x.0));
        }
        if w_ {
            s.push_str(&format!("{:>7} ", x.1));
        }
        if c_ {
            s.push_str(&format!("{:>7} ", x.2));
        }
        let t = s.trim_end();
        // A single count has no padding (as `wc -l` prints it).
        let t = if (l_ as u8 + w_ as u8 + c_ as u8) == 1 { t.trim_start() } else { t };
        puts(t);
        if !name.is_empty() {
            puts(" ");
            puts(name);
        }
        puts("\n");
    };
    for (name, d) in &inputs {
        let lines = d.iter().filter(|&&b| b == b'\n').count();
        let words = String::from_utf8_lossy(d).split_whitespace().count();
        let x = (lines, words, d.len());
        tot = (tot.0 + x.0, tot.1 + x.1, tot.2 + x.2);
        line(l, w, c, x, name);
    }
    if inputs.len() > 1 {
        line(l, w, c, tot, "total");
    }
    st
}

pub fn sort(a: &[String]) -> i32 {
    let (flags, files) = opts(a);
    let (rev, num, uniq) = (flags.contains(&'r'), flags.contains(&'n'), flags.contains(&'u'));
    let mut st = 0;
    let data = read_all("sort", &files, &mut st);
    let text = String::from_utf8_lossy(&data).into_owned();
    let mut ls: Vec<&str> = text.lines().collect();
    let key = |s: &str| -> i64 {
        let t = s.trim_start();
        let end = t.char_indices().take_while(|(i, c)| c.is_ascii_digit() || (*i == 0 && (*c == '-' || *c == '+'))).last().map_or(0, |(i, c)| i + c.len_utf8());
        t[..end].parse().unwrap_or(0)
    };
    if num {
        ls.sort_by(|x, y| key(x).cmp(&key(y)).then(x.cmp(y)));
    } else {
        ls.sort();
    }
    if rev {
        ls.reverse();
    }
    if uniq {
        ls.dedup();
    }
    for l in ls {
        puts(l);
        puts("\n");
    }
    st
}

pub fn uniq(a: &[String]) -> i32 {
    let (flags, files) = opts(a);
    let (count, dups, only) = (flags.contains(&'c'), flags.contains(&'d'), flags.contains(&'u'));
    let mut st = 0;
    let data = read_all("uniq", &files, &mut st);
    let text = String::from_utf8_lossy(&data).into_owned();
    let mut groups: Vec<(&str, usize)> = Vec::new();
    for l in text.lines() {
        match groups.last_mut() {
            Some((p, n)) if *p == l => *n += 1,
            _ => groups.push((l, 1)),
        }
    }
    for (l, n) in groups {
        if (dups && n < 2) || (only && n > 1) {
            continue;
        }
        if count {
            puts(&format!("{:>7} {}\n", n, l));
        } else {
            puts(l);
            puts("\n");
        }
    }
    st
}

fn ranges(spec: &str) -> Vec<(usize, usize)> {
    spec.split(',')
        .filter_map(|p| {
            let (a, b) = match p.split_once('-') {
                Some((a, b)) => (a.parse().unwrap_or(1), if b.is_empty() { usize::MAX } else { b.parse().unwrap_or(usize::MAX) }),
                None => {
                    let n = p.parse().ok()?;
                    (n, n)
                }
            };
            Some((a, b))
        })
        .collect()
}

pub fn cut(a: &[String]) -> i32 {
    let mut delim = '\t';
    let mut fields: Option<Vec<(usize, usize)>> = None;
    let mut chars: Option<Vec<(usize, usize)>> = None;
    let mut files = Vec::new();
    let mut i = 0;
    while i < a.len() {
        let x = &a[i];
        if let Some(v) = x.strip_prefix("-d") {
            let v = if v.is_empty() {
                i += 1;
                a.get(i).map(|s| s.as_str()).unwrap_or("\t")
            } else {
                v
            };
            delim = v.chars().next().unwrap_or('\t');
        } else if let Some(v) = x.strip_prefix("-f") {
            let v = if v.is_empty() {
                i += 1;
                a.get(i).map(|s| s.as_str()).unwrap_or("1")
            } else {
                v
            };
            fields = Some(ranges(v));
        } else if let Some(v) = x.strip_prefix("-c") {
            let v = if v.is_empty() {
                i += 1;
                a.get(i).map(|s| s.as_str()).unwrap_or("1")
            } else {
                v
            };
            chars = Some(ranges(v));
        } else {
            files.push(x.clone());
        }
        i += 1;
    }
    let mut st = 0;
    let data = read_all("cut", &files, &mut st);
    let text = String::from_utf8_lossy(&data).into_owned();
    let inr = |r: &[(usize, usize)], n: usize| r.iter().any(|&(lo, hi)| n >= lo && n <= hi);
    for l in text.lines() {
        if let Some(r) = &fields {
            if !l.contains(delim) {
                puts(l);
            } else {
                let sel: Vec<&str> = l.split(delim).enumerate().filter(|(i, _)| inr(r, i + 1)).map(|(_, f)| f).collect();
                let mut d = [0u8; 4];
                puts(&sel.join(delim.encode_utf8(&mut d)));
            }
        } else if let Some(r) = &chars {
            let s: String = l.chars().enumerate().filter(|(i, _)| inr(r, i + 1)).map(|(_, c)| c).collect();
            puts(&s);
        } else {
            eprint("cut: you must specify a list of fields or characters\n");
            return 1;
        }
        puts("\n");
    }
    st
}

pub fn unescape(s: &str) -> String {
    let mut out = String::new();
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('e') => out.push('\x1b'),
            Some('0') => out.push('\0'),
            Some('\\') => out.push('\\'),
            Some(o) => {
                out.push('\\');
                out.push(o);
            }
            None => out.push('\\'),
        }
    }
    out
}

fn expand_set(s: &str) -> Vec<char> {
    let s = unescape(s);
    let mut out = Vec::new();
    for (cls, set) in [
        ("[:lower:]", "abcdefghijklmnopqrstuvwxyz"),
        ("[:upper:]", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
        ("[:digit:]", "0123456789"),
        ("[:space:]", " \t\n"),
        ("[:alpha:]", "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"),
    ] {
        if s == cls {
            return set.chars().collect();
        }
    }
    let c: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < c.len() {
        if i + 2 < c.len() && c[i + 1] == '-' {
            let (lo, hi) = (c[i] as u32, c[i + 2] as u32);
            for x in lo..=hi {
                if let Some(ch) = char::from_u32(x) {
                    out.push(ch);
                }
            }
            i += 3;
        } else {
            out.push(c[i]);
            i += 1;
        }
    }
    out
}

pub fn tr(a: &[String]) -> i32 {
    let (flags, ops) = opts(a);
    let (del, squeeze) = (flags.contains(&'d'), flags.contains(&'s'));
    if ops.is_empty() || (!del && !squeeze && ops.len() < 2) {
        eprint("tr: missing operand\n");
        return 1;
    }
    let s1 = expand_set(&ops[0]);
    let s2 = ops.get(1).map(|s| expand_set(s)).unwrap_or_default();
    let text = String::from_utf8_lossy(&read_fd(0)).into_owned();
    let mut out = String::new();
    let mut last: Option<char> = None;
    for ch in text.chars() {
        let pos = s1.iter().position(|&x| x == ch);
        let mapped = match pos {
            Some(_) if del => continue,
            Some(p) if !s2.is_empty() => Some(*s2.get(p).unwrap_or_else(|| s2.last().unwrap())),
            Some(p) => Some(s1[p]),
            None => None,
        };
        let o = mapped.unwrap_or(ch);
        if squeeze && mapped.is_some() && last == Some(o) {
            continue;
        }
        last = if mapped.is_some() { Some(o) } else { None };
        out.push(o);
    }
    puts(&out);
    0
}

pub fn rev(a: &[String]) -> i32 {
    let (_f, files) = opts(a);
    let mut st = 0;
    let data = read_all("rev", &files, &mut st);
    for l in String::from_utf8_lossy(&data).lines() {
        let r: String = l.chars().rev().collect();
        puts(&r);
        puts("\n");
    }
    st
}

pub fn nl(a: &[String]) -> i32 {
    let (_f, files) = opts(a);
    let mut st = 0;
    let data = read_all("nl", &files, &mut st);
    let mut n = 0;
    for l in String::from_utf8_lossy(&data).lines() {
        if l.is_empty() {
            puts("\n");
        } else {
            n += 1;
            puts(&format!("{:>6}\t{}\n", n, l));
        }
    }
    st
}

pub fn seq(a: &[String]) -> i32 {
    let n: Vec<i64> = a.iter().filter_map(|s| s.parse().ok()).collect();
    let (first, inc, last) = match n.len() {
        1 => (1, 1, n[0]),
        2 => (n[0], 1, n[1]),
        3 => (n[0], n[1], n[2]),
        _ => {
            eprint("seq: usage: seq [FIRST [INCREMENT]] LAST\n");
            return 1;
        }
    };
    if inc == 0 {
        return 1;
    }
    let mut i = first;
    while (inc > 0 && i <= last) || (inc < 0 && i >= last) {
        puts(&format!("{}\n", i));
        i += inc;
    }
    0
}

pub fn yes(a: &[String]) -> i32 {
    let line = if a.is_empty() { String::from("y\n") } else { format!("{}\n", a.join(" ")) };
    let mut chunk = Vec::new();
    while chunk.len() < 4096 {
        chunk.extend_from_slice(line.as_bytes());
    }
    // Ends when the reader goes away (write fails) or the terminal kills it (Ctrl+C).
    loop {
        if liboos::write(1, &chunk) <= 0 {
            return 1;
        }
    }
}

pub fn printf(a: &[String]) -> i32 {
    let fmt = match a.first() {
        Some(f) => unescape(f),
        None => {
            eprint("printf: usage: printf FORMAT [ARGUMENT...]\n");
            return 1;
        }
    };
    let args = &a[1..];
    let mut ai = 0;
    loop {
        let start_ai = ai;
        let mut it = fmt.chars().peekable();
        while let Some(c) = it.next() {
            if c != '%' {
                let mut b = [0u8; 4];
                puts(c.encode_utf8(&mut b));
                continue;
            }
            let mut spec = String::new();
            while let Some(&n) = it.peek() {
                if n.is_ascii_digit() || n == '-' || n == '.' || n == '0' || n == '+' {
                    spec.push(n);
                    it.next();
                } else {
                    break;
                }
            }
            let conv = match it.next() {
                Some(c) => c,
                None => break,
            };
            if conv == '%' {
                puts("%");
                continue;
            }
            let arg = args.get(ai).map(|s| s.as_str()).unwrap_or("");
            ai += 1;
            let body = match conv {
                's' => String::from(arg),
                'd' | 'i' => format!("{}", arg.parse::<i64>().unwrap_or(0)),
                'u' => format!("{}", arg.parse::<u64>().unwrap_or(0)),
                'x' => format!("{:x}", arg.parse::<i64>().unwrap_or(0)),
                'X' => format!("{:X}", arg.parse::<i64>().unwrap_or(0)),
                'o' => format!("{:o}", arg.parse::<i64>().unwrap_or(0)),
                'c' => arg.chars().next().map(String::from).unwrap_or_default(),
                _ => String::new(),
            };
            let left = spec.starts_with('-');
            let zero = spec.trim_start_matches('-').starts_with('0') && !left;
            let width: usize = spec.trim_start_matches(|c| c == '-' || c == '0' || c == '+').split('.').next().and_then(|w| w.parse().ok()).unwrap_or(0);
            let len = body.chars().count();
            if len >= width {
                puts(&body);
            } else if left {
                puts(&body);
                puts(&" ".repeat(width - len));
            } else {
                puts(&if zero { "0" } else { " " }.repeat(width - len));
                puts(&body);
            }
        }
        // The format is reused while arguments are left over.
        if ai >= args.len() || ai == start_ai {
            break;
        }
    }
    0
}

pub fn env(a: &[String]) -> i32 {
    let mut vars: Vec<String> = Vec::new();
    let mut i = 0;
    while i < a.len() && a[i].contains('=') {
        vars.push(a[i].clone());
        i += 1;
    }
    if i >= a.len() {
        // No command: print the environment (the shell's exported variables).
        for e in crate::ENV_STRINGS() {
            puts(&e);
            puts("\n");
        }
        for v in vars {
            puts(&v);
            puts("\n");
        }
        return 0;
    }
    let path = match crate::find_in_path(&a[i]) {
        Some(p) => p,
        None => {
            eprint(&format!("env: '{}': No such file or directory\n", a[i]));
            return 127;
        }
    };
    let mut env: Vec<String> = crate::ENV_STRINGS().into_iter().filter(|e| !vars.iter().any(|v| v.split('=').next() == e.split('=').next())).collect();
    env.extend(vars);
    spawn_wait(&path, &a[i..], &env)
}

fn spawn_wait(path: &str, argv: &[String], env: &[String]) -> i32 {
    flush();
    let args: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
    let env_r: Vec<&str> = env.iter().map(|s| s.as_str()).collect();
    match liboos::process::spawn_with(&liboos::process::SpawnOptions {
        path,
        args: &args,
        env: &env_r,
        fd_map: &[(0, 0), (1, 1), (2, 2)],
        inherit: false,
        caps: 0,
    }) {
        Ok(pid) => match liboos::process::wait_pid(pid) {
            Ok(s) => s.code().unwrap_or(128 + s.signal().unwrap_or(0)),
            Err(_) => 1,
        },
        Err(_) => {
            eprint(&format!("cannot execute {}\n", path));
            126
        }
    }
}

pub fn xargs(a: &[String]) -> i32 {
    let mut per: usize = usize::MAX;
    let mut repl: Option<String> = None;
    let mut i = 0;
    while i < a.len() && a[i].starts_with('-') {
        match a[i].as_str() {
            "-n" => {
                i += 1;
                per = a.get(i).and_then(|s| s.parse().ok()).unwrap_or(1);
            }
            "-I" => {
                i += 1;
                repl = a.get(i).cloned();
                per = 1;
            }
            _ => {}
        }
        i += 1;
    }
    let cmd: Vec<String> = if i < a.len() { a[i..].to_vec() } else { alloc::vec![String::from("echo")] };
    let text = String::from_utf8_lossy(&read_fd(0)).into_owned();
    let items: Vec<String> = if repl.is_some() { text.lines().map(String::from).collect() } else { text.split_whitespace().map(String::from).collect() };
    if items.is_empty() {
        return 0;
    }
    let path = match crate::find_in_path(&cmd[0]) {
        Some(p) => p,
        None => {
            eprint(&format!("xargs: {}: command not found\n", cmd[0]));
            return 127;
        }
    };
    let env = crate::ENV_STRINGS();
    let mut st = 0;
    for chunk in items.chunks(per.max(1)) {
        let mut argv: Vec<String> = Vec::new();
        match &repl {
            Some(r) => argv.extend(cmd.iter().map(|c| c.replace(r.as_str(), &chunk[0]))),
            None => {
                argv.extend(cmd.iter().cloned());
                argv.extend(chunk.iter().cloned());
            }
        }
        let s = spawn_wait(&path, &argv, &env);
        if s != 0 {
            st = if s == 255 { 1 } else { 123 };
        }
    }
    st
}

pub fn grep(a: &[String], egrep: bool) -> i32 {
    let mut flags: Vec<char> = Vec::new();
    let mut pattern: Option<String> = None;
    let mut files: Vec<String> = Vec::new();
    let mut i = 0;
    while i < a.len() {
        let x = &a[i];
        if x == "-e" && i + 1 < a.len() {
            pattern = Some(a[i + 1].clone());
            i += 2;
            continue;
        }
        if x.len() > 1 && x.starts_with('-') {
            flags.extend(x[1..].chars());
        } else if pattern.is_none() {
            pattern = Some(x.clone());
        } else {
            files.push(x.clone());
        }
        i += 1;
    }
    let pattern = match pattern {
        Some(p) => p,
        None => {
            eprint("usage: grep [-ivnclLqoEFrwxhH] PATTERN [FILE...]\n");
            return 2;
        }
    };
    let f = |c: char| flags.contains(&c);
    let (icase, invert, number, count, list, quiet, only) = (f('i'), f('v'), f('n'), f('c'), f('l'), f('q'), f('o'));
    let extended = egrep || f('E');
    let basic = !extended && !f('F');
    let mut pat = if f('F') {
        let mut e = String::new();
        for c in pattern.chars() {
            if "\\.[]*+?(){}|^$".contains(c) {
                e.push('\\');
            }
            e.push(c);
        }
        e
    } else {
        pattern.clone()
    };
    if f('w') {
        pat = if basic { format!("\\b\\({}\\)\\b", pat) } else { format!("\\b({})\\b", pat) };
    }
    if f('x') {
        pat = if basic { format!("^\\({}\\)$", pat) } else { format!("^({})$", pat) };
    }
    let re = match crate::regex::Regex::build(&pat, basic, icase) {
        Ok(r) => r,
        Err(e) => {
            eprint(&format!("grep: invalid pattern '{}': {}\n", pattern, e));
            return 2;
        }
    };
    // Inputs (name, bytes). -r walks directories.
    let mut inputs: Vec<(String, Vec<u8>)> = Vec::new();
    let mut st = 1;
    let rec = f('r') || f('R');
    if files.is_empty() {
        if rec {
            files.push(String::from("."));
        } else {
            inputs.push((String::from("(standard input)"), read_fd(0)));
        }
    }
    for fl in &files {
        let p = abs(fl);
        match liboos::fs::stat(&p) {
            Some(s) if s.is_dir && rec => {
                let mut stack = alloc::vec![(p.clone(), String::from(fl.trim_end_matches('/')))];
                while let Some((dir, shown)) = stack.pop() {
                    if let Some(mut es) = liboos::fs::read_dir(&dir) {
                        es.sort_by(|x, y| y.name.cmp(&x.name));
                        for e in es {
                            let full = if dir == "/" { format!("/{}", e.name) } else { format!("{}/{}", dir, e.name) };
                            if full == "/proc" || full == "/sys" {
                                continue;
                            }
                            let sh = format!("{}/{}", shown, e.name);
                            if e.is_dir {
                                stack.push((full, sh));
                            } else if let Some(d) = liboos::fs::read_file(&full) {
                                if !d.contains(&0) {
                                    inputs.push((sh, d));
                                }
                            }
                        }
                    }
                }
            }
            Some(s) if s.is_dir => eprint(&format!("grep: {}: Is a directory\n", fl)),
            Some(_) => match liboos::fs::read_file(&p) {
                Some(d) => inputs.push((fl.clone(), d)),
                None => {
                    eprint(&format!("grep: {}: cannot read\n", fl));
                    st = 2;
                }
            },
            None => {
                eprint(&format!("grep: {}: No such file or directory\n", fl));
                st = 2;
            }
        }
    }
    let show_name = (inputs.len() > 1 || rec) && !f('h') || f('H');
    for (name, data) in &inputs {
        let text = String::from_utf8_lossy(data).into_owned();
        let mut n_match = 0usize;
        for (ln, line) in text.lines().enumerate() {
            let chars: Vec<char> = line.chars().collect();
            let m = re.find_chars(&chars);
            let hit = m.is_some() != invert;
            if !hit {
                continue;
            }
            n_match += 1;
            if st == 1 {
                st = 0;
            }
            if quiet {
                flush();
                return 0;
            }
            if list || count {
                continue;
            }
            let mut prefix = String::new();
            if show_name {
                prefix.push_str(name);
                prefix.push(':');
            }
            if number {
                prefix.push_str(&format!("{}:", ln + 1));
            }
            if only && !invert {
                let mut from = 0;
                while from <= chars.len() {
                    match re.find_chars(&chars[from..]) {
                        Some((s, e)) if e > s => {
                            let t: String = chars[from + s..from + e].iter().collect();
                            puts(&format!("{}{}\n", prefix, t));
                            from += e;
                        }
                        _ => break,
                    }
                }
            } else {
                puts(&prefix);
                puts(line);
                puts("\n");
            }
        }
        if count {
            puts(&format!("{}{}\n", if show_name { format!("{}:", name) } else { String::new() }, n_match));
        }
        if list && n_match > 0 {
            puts(&format!("{}\n", name));
        }
    }
    st
}
