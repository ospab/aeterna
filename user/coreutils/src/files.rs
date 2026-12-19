// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! File commands: ls cat mkdir rmdir rm cp mv touch stat tee.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::{abs, eprint, flush, put, puts};

/// Split options (`-la`) from operands. `--` ends options.
pub fn opts(a: &[String]) -> (Vec<char>, Vec<String>) {
    opts_with_ls_one(a, false)
}

fn opts_with_ls_one(a: &[String], ls_one: bool) -> (Vec<char>, Vec<String>) {
    let mut flags = Vec::new();
    let mut rest = Vec::new();
    let mut done = false;
    for x in a {
        if !done && x == "--" {
            done = true;
        } else if !done && x.len() > 1 && x.starts_with('-') &&
            (!x[1..].starts_with(|c: char| c.is_ascii_digit())
                || (ls_one && x[1..].chars().all(|c| matches!(c, '1' | 'a' | 'l' | 'd')))) {
            flags.extend(x[1..].chars());
        } else {
            rest.push(x.clone());
        }
    }
    (flags, rest)
}

// Mutating commands must validate every option before inspecting or writing any paths.
fn mutation_opts(
    cmd: &str,
    args: &[String],
    allowed: &str,
) -> Result<(Vec<char>, Vec<String>), i32> {
    let mut flags = Vec::new();
    let mut operands = Vec::new();
    let mut options = true;
    for arg in args {
        if options && arg == "--" {
            options = false;
        } else if let Some(cluster) = arg.strip_prefix('-').filter(|s| options && !s.is_empty()) {
            if !cluster.chars().all(|c| allowed.contains(c)) {
                eprint(&format!("{cmd}: unsupported option {arg:?}; use -- before dash-prefixed paths\n"));
                return Err(2);
            }
            flags.extend(cluster.chars());
        } else {
            operands.push(arg.clone());
        }
    }
    Ok((flags, operands))
}

fn base(p: &str) -> &str {
    p.trim_end_matches('/').rsplit('/').next().unwrap_or(p)
}

fn join(dir: &str, name: &str) -> String {
    if dir == "/" { format!("/{}", name) } else { format!("{}/{}", dir, name) }
}

pub fn ls(a: &[String]) -> i32 {
    let (flags, mut paths) = opts_with_ls_one(a, true);
    let long = flags.contains(&'l');
    let all = flags.contains(&'a');
    let one = flags.contains(&'1');
    let tty = liboos::tty::isatty(1);
    let color = tty;
    if paths.is_empty() {
        paths.push(String::from("."));
    }
    let multi = paths.len() > 1;
    let mut st = 0;
    let mut first = true;
    // Files named on the command line first, then directories.
    let mut dirs: Vec<(String, String)> = Vec::new();
    let mut singles: Vec<(String, bool, u64)> = Vec::new();
    for p in &paths {
        match liboos::fs::stat(&abs(p)) {
            None => {
                eprint(&format!("ls: cannot access '{}': No such file or directory\n", p));
                st = 2;
            }
            Some(s) if s.is_dir && !flags.contains(&'d') => dirs.push((p.clone(), abs(p))),
            Some(s) => singles.push((p.clone(), s.is_dir, s.size)),
        }
    }
    if !singles.is_empty() {
        show(&singles, long, one, color, tty);
        first = false;
    }
    for (shown, path) in dirs {
        if multi {
            if !first {
                puts("\n");
            }
            puts(&format!("{}:\n", shown));
        }
        first = false;
        let mut ents: Vec<(String, bool, u64)> = match liboos::fs::read_dir(&path) {
            Some(e) => e.into_iter().filter(|e| all || !e.name.starts_with('.')).map(|e| (e.name, e.is_dir, e.size)).collect(),
            None => {
                eprint(&format!("ls: cannot open directory '{}'\n", shown));
                st = 2;
                continue;
            }
        };
        ents.sort_by(|x, y| x.0.cmp(&y.0));
        show(&ents, long, one, color, tty);
    }
    st
}

fn show(ents: &[(String, bool, u64)], long: bool, one: bool, color: bool, tty: bool) {
    let paint = |name: &str, dir: bool| -> String {
        if dir && color { format!("\x1b[34m{}\x1b[0m", name) } else { String::from(name) }
    };
    if long {
        for (n, d, s) in ents {
            // Liboos supplies the directory flag and size, not permission bits.
            puts(&format!("{} {:>9} {}\n", if *d { 'd' } else { '-' }, s, paint(n, *d)));
        }
    } else if one || !tty {
        for (n, d, _) in ents {
            puts(&paint(n, *d));
            puts("\n");
        }
    } else {
        let cols = liboos::tty::size(1).0.max(20) as usize;
        let w = ents.iter().map(|e| e.0.chars().count()).max().unwrap_or(1) + 2;
        let per = (cols / w).max(1);
        for (i, (n, d, _)) in ents.iter().enumerate() {
            puts(&paint(n, *d));
            if (i + 1) % per == 0 || i + 1 == ents.len() {
                puts("\n");
            } else {
                for _ in n.chars().count()..w {
                    puts(" ");
                }
            }
        }
    }
}

#[cfg(test)]
mod ls_tests {
    use super::*;

    #[test]
    fn one_is_a_listing_option_without_changing_other_commands_or_paths() {
        let args = ["-1", "-1a", "-al1", "-123", "--", "-1"].map(String::from);
        assert_eq!(opts_with_ls_one(&args, true), (
            alloc::vec!['1', '1', 'a', 'a', 'l', '1'],
            ["-123", "-1"].map(String::from).to_vec(),
        ));
        assert_eq!(opts(&args), (
            alloc::vec!['a', 'l', '1'],
            ["-1", "-1a", "-123", "-1"].map(String::from).to_vec(),
        ));
    }
}

pub fn cat(a: &[String]) -> i32 {
    let (_f, files) = opts(a);
    let mut st = 0;
    let mut buf = alloc::vec![0u8; 4096];
    let mut one = |fd: u64| loop {
        let n = liboos::read(fd, &mut buf);
        if n <= 0 {
            break;
        }
        put(&buf[..n as usize]);
    };
    if files.is_empty() {
        one(0);
        return 0;
    }
    for f in &files {
        if f == "-" {
            one(0);
            continue;
        }
        let p = abs(f);
        match liboos::fs::stat(&p) {
            None => {
                eprint(&format!("cat: {}: No such file or directory\n", f));
                st = 1;
            }
            Some(s) if s.is_dir => {
                eprint(&format!("cat: {}: Is a directory\n", f));
                st = 1;
            }
            Some(_) => {
                let fd = liboos::open(&p, liboos::O_READ);
                if fd < 0 {
                    eprint(&format!("cat: {}: cannot open\n", f));
                    st = 1;
                } else {
                    one(fd as u64);
                    liboos::close(fd as u64);
                }
            }
        }
        flush();
    }
    st
}

pub fn mkdir(a: &[String]) -> i32 {
    let (flags, dirs) = opts(a);
    let parents = flags.contains(&'p');
    let mut st = 0;
    if dirs.is_empty() {
        eprint("mkdir: missing operand\n");
        return 1;
    }
    for d in &dirs {
        let p = abs(d);
        if parents {
            let mut cur = String::new();
            for c in p.split('/').filter(|c| !c.is_empty()) {
                cur.push('/');
                cur.push_str(c);
                if liboos::fs::stat(&cur).is_none() && !liboos::fs::mkdir(&cur) {
                    eprint(&format!("mkdir: cannot create directory '{}'\n", d));
                    st = 1;
                    break;
                }
            }
        } else if liboos::fs::stat(&p).is_some() {
            eprint(&format!("mkdir: cannot create directory '{}': File exists\n", d));
            st = 1;
        } else if !liboos::fs::mkdir(&p) {
            eprint(&format!("mkdir: cannot create directory '{}'\n", d));
            st = 1;
        }
    }
    st
}

pub fn rmdir(a: &[String]) -> i32 {
    let (_f, dirs) = opts(a);
    let mut st = 0;
    for d in &dirs {
        let p = abs(d);
        match liboos::fs::stat(&p) {
            None => {
                eprint(&format!("rmdir: failed to remove '{}': No such file or directory\n", d));
                st = 1;
            }
            Some(s) if !s.is_dir => {
                eprint(&format!("rmdir: failed to remove '{}': Not a directory\n", d));
                st = 1;
            }
            Some(_) => {
                if liboos::fs::read_dir(&p).map_or(false, |e| !e.is_empty()) {
                    eprint(&format!("rmdir: failed to remove '{}': Directory not empty\n", d));
                    st = 1;
                } else if !liboos::fs::remove(&p) {
                    eprint(&format!("rmdir: failed to remove '{}'\n", d));
                    st = 1;
                }
            }
        }
    }
    st
}

fn remove_tree(p: &str) -> bool {
    if let Some(s) = liboos::fs::stat(p) {
        if s.is_dir {
            if let Some(es) = liboos::fs::read_dir(p) {
                for e in es {
                    if !remove_tree(&join(p, &e.name)) {
                        return false;
                    }
                }
            }
        }
    }
    liboos::fs::remove(p)
}

pub fn rm(a: &[String]) -> i32 {
    let (flags, files) = match mutation_opts("rm", a, "rRf") {
        Ok(parsed) => parsed,
        Err(status) => return status,
    };
    let rec = flags.contains(&'r') || flags.contains(&'R');
    let force = flags.contains(&'f');
    let mut st = 0;
    if files.is_empty() && !force {
        eprint("rm: missing operand\n");
        return 1;
    }
    for f in &files {
        let p = abs(f);
        match liboos::fs::stat(&p) {
            None => {
                if !force {
                    eprint(&format!("rm: cannot remove '{}': No such file or directory\n", f));
                    st = 1;
                }
            }
            Some(s) if s.is_dir && !rec => {
                eprint(&format!("rm: cannot remove '{}': Is a directory\n", f));
                st = 1;
            }
            Some(_) => {
                if !remove_tree(&p) {
                    eprint(&format!("rm: cannot remove '{}'\n", f));
                    st = 1;
                }
            }
        }
    }
    st
}

fn copy_tree(src: &str, dst: &str) -> bool {
    let s = match liboos::fs::stat(src) {
        Some(s) => s,
        None => return false,
    };
    if s.is_dir {
        if liboos::fs::stat(dst).is_none() && !liboos::fs::mkdir(dst) {
            return false;
        }
        if let Some(es) = liboos::fs::read_dir(src) {
            for e in es {
                if !copy_tree(&join(src, &e.name), &join(dst, &e.name)) {
                    return false;
                }
            }
        }
        true
    } else {
        match liboos::fs::read_file(src) {
            Some(d) => liboos::fs::write_file(dst, &d),
            None => false,
        }
    }
}

/// Destination of a copy or move: inside `dst` if it is a directory.
fn target(src: &str, dst: &str) -> String {
    let d = abs(dst);
    if liboos::fs::stat(&d).map_or(false, |s| s.is_dir) { join(&d, base(src)) } else { d }
}

pub fn cp(a: &[String]) -> i32 {
    let (flags, ops) = match mutation_opts("cp", a, "rR") {
        Ok(parsed) => parsed,
        Err(status) => return status,
    };
    let rec = flags.contains(&'r') || flags.contains(&'R');
    if ops.len() < 2 {
        eprint("cp: missing file operand\n");
        return 1;
    }
    let dst = ops.last().unwrap();
    let srcs = &ops[..ops.len() - 1];
    let dst_is_dir = liboos::fs::stat(&abs(dst)).map_or(false, |s| s.is_dir);
    if srcs.len() > 1 && !dst_is_dir {
        eprint(&format!("cp: target '{}' is not a directory\n", dst));
        return 1;
    }
    let mut st = 0;
    for s in srcs {
        let sp = abs(s);
        match liboos::fs::stat(&sp) {
            None => {
                eprint(&format!("cp: cannot stat '{}': No such file or directory\n", s));
                st = 1;
            }
            Some(x) if x.is_dir && !rec => {
                eprint(&format!("cp: -r not specified; omitting directory '{}'\n", s));
                st = 1;
            }
            Some(_) => {
                if !copy_tree(&sp, &target(s, dst)) {
                    eprint(&format!("cp: cannot copy '{}'\n", s));
                    st = 1;
                }
            }
        }
    }
    st
}

pub fn mv(a: &[String]) -> i32 {
    let (_, ops) = match mutation_opts("mv", a, "") {
        Ok(parsed) => parsed,
        Err(status) => return status,
    };
    if ops.len() < 2 {
        eprint("mv: missing file operand\n");
        return 1;
    }
    let dst = ops.last().unwrap();
    let srcs = &ops[..ops.len() - 1];
    let dst_is_dir = liboos::fs::stat(&abs(dst)).map_or(false, |s| s.is_dir);
    if srcs.len() > 1 && !dst_is_dir {
        eprint(&format!("mv: target '{}' is not a directory\n", dst));
        return 1;
    }
    let mut st = 0;
    for s in srcs {
        let sp = abs(s);
        if liboos::fs::stat(&sp).is_none() {
            eprint(&format!("mv: cannot stat '{}': No such file or directory\n", s));
            st = 1;
            continue;
        }
        let t = target(s, dst);
        if !liboos::fs::rename(&sp, &t) {
            // Different volumes or a rename the filesystem refuses: copy, then remove.
            if copy_tree(&sp, &t) && remove_tree(&sp) {
                continue;
            }
            eprint(&format!("mv: cannot move '{}'\n", s));
            st = 1;
        }
    }
    st
}

pub fn touch(a: &[String]) -> i32 {
    let (_f, files) = opts(a);
    let mut st = 0;
    for f in &files {
        let p = abs(f);
        if liboos::fs::stat(&p).is_none() {
            if !liboos::fs::write_file(&p, b"") {
                eprint(&format!("touch: cannot touch '{}'\n", f));
                st = 1;
            }
        }
    }
    st
}

pub fn stat(a: &[String]) -> i32 {
    let (_f, files) = opts(a);
    let mut st = 0;
    for f in &files {
        match liboos::fs::stat(&abs(f)) {
            Some(s) => puts(&format!("  File: {}\n  Size: {}\n  Type: {}\n", f, s.size, if s.is_dir { "directory" } else { "regular file" })),
            None => {
                eprint(&format!("stat: cannot stat '{}': No such file or directory\n", f));
                st = 1;
            }
        }
    }
    st
}

struct TeeOutput<'a> {
    name: &'a str,
    fd: u64,
    failed: bool,
}

impl TeeOutput<'_> {
    fn write(&mut self, mut bytes: &[u8]) -> bool {
        while !self.failed && !bytes.is_empty() {
            let n = liboos::write(self.fd, bytes);
            if n <= 0 || n as usize > bytes.len() {
                eprint(&format!("tee: {:?}: write failed\n", self.name));
                self.failed = true;
            } else {
                bytes = &bytes[n as usize..];
            }
        }
        !self.failed
    }
}

/// Copy stdin to stdout and the named files, retaining failures from any stream.
pub fn tee(a: &[String]) -> i32 {
    let (flags, files) = match mutation_opts("tee", a, "a") {
        Ok(parsed) => parsed,
        Err(status) => return status,
    };
    let mode = liboos::O_WRITE | if flags.contains(&'a') { liboos::O_APPEND } else { 0 };
    let mut outputs = alloc::vec![TeeOutput { name: "standard output", fd: 1, failed: false }];
    let mut status = 0;
    for name in &files {
        let path = abs(name);
        // A directory can open in append mode but cannot be a tee destination, even at EOF.
        if liboos::fs::stat(&path).is_some_and(|s| s.is_dir) {
            eprint(&format!("tee: {name:?}: Is a directory\n"));
            status = 1;
            continue;
        }
        let fd = liboos::open(&path, mode);
        if fd < 0 {
            eprint(&format!("tee: {name:?}: cannot open\n"));
            status = 1;
        } else {
            outputs.push(TeeOutput { name, fd: fd as u64, failed: false });
        }
    }

    let mut buf = alloc::vec![0u8; 4096];
    loop {
        let n = liboos::read(0, &mut buf);
        if n == 0 {
            break;
        }
        if n < 0 || n as usize > buf.len() {
            eprint("tee: standard input: read failed\n");
            status = 1;
            break;
        }
        let chunk = &buf[..n as usize];
        // Do not use the coreutils stdout buffer: it exits immediately on a closed pipe.
        for output in &mut outputs {
            if !output.write(chunk) {
                status = 1;
            }
        }
    }
    // Close only descriptors opened by tee, not the inherited stdout.
    for output in outputs.into_iter().skip(1) {
        if liboos::close(output.fd) < 0 {
            eprint(&format!("tee: {:?}: close failed\n", output.name));
            status = 1;
        }
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| String::from(*s)).collect()
    }

    #[test]
    fn keeps_real_flags_and_literal_paths_after_double_dash() {
        let (flags, operands) =
            mutation_opts("rm", &args(&["-rf", "one", "-R", "--", "-1", "--", "-i"]), "rRf").unwrap();
        assert_eq!(flags, ['r', 'f', 'R']);
        assert_eq!(operands, ["one", "-1", "--", "-i"]);
        let (flags, operands) = mutation_opts("cp", &args(&["-R", "-", "dst"]), "rR").unwrap();
        assert_eq!(flags, ['R']);
        assert_eq!(operands, ["-", "dst"]);
        let (flags, operands) = mutation_opts("mv", &args(&["--", "-n", "-t"]), "").unwrap();
        assert!(flags.is_empty());
        assert_eq!(operands, ["-n", "-t"]);
        assert_eq!(rm(&args(&["-f"])), 0);
    }

    #[test]
    fn rejects_all_unsupported_flags_before_resolving_paths() {
        for flags in ["-i", "-ri", "--interactive", "-n", "-1", "-💥"] {
            assert_eq!(rm(&args(&["one", flags])), 2, "{flags}");
        }
        for flags in ["-n", "-Rin", "--no-clobber", "-f", "-1"] {
            assert_eq!(cp(&args(&["one", "two", flags])), 2, "{flags}");
        }
        for flags in ["-n", "-i", "--no-clobber", "-f", "-1"] {
            assert_eq!(mv(&args(&["one", "two", flags])), 2, "{flags}");
        }
    }
}
