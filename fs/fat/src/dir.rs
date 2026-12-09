/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab

Directories: 32-byte entries, long names in front of the short one.
*/

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::{le16, le32, Disk, Error, Fat, Info, Result, MAX_DIRS, MAX_DIR_BYTES};

#[derive(Clone)]
pub struct Ent {
    pub name: String,
    pub sfn: [u8; 11],
    pub attr: u8,
    pub cluster: u32,
    pub size: u32,
    /// Last change.
    pub date: u16,
    pub time: u16,
    /// First entry of the long name, and the short entry.
    pub start: usize,
    pub slot: usize,
}

impl Ent {
    pub fn is_dir(&self) -> bool { self.attr & 0x10 != 0 }
    pub fn read_only(&self) -> bool { self.attr & 0x01 != 0 }
    pub fn info(&self) -> Info {
        let size = if self.is_dir() { 0 } else { self.size as u64 };
        Info { name: self.name.clone(), is_dir: self.is_dir(), size, date: self.date, time: self.time }
    }
}

/// Positions of the 13 characters in an entry of a long name.
const LFN: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];

/// A character of a short name. Russian letters as in code page 866.
pub fn oem(c: u8) -> char {
    match c {
        0x20..=0x7E => c as char,
        0x80..=0xAF => char::from_u32(0x410 + (c as u32 - 0x80)).unwrap_or('_'),
        0xE0..=0xEF => char::from_u32(0x440 + (c as u32 - 0xE0)).unwrap_or('_'),
        0xF0 => 'Ё',
        0xF1 => 'ё',
        _ => '_',
    }
}

fn checksum(sfn: &[u8]) -> u8 {
    sfn.iter().fold(0u8, |s, &c| s.rotate_right(1).wrapping_add(c))
}

pub fn check_name(n: &str) -> Result<()> {
    let bad = |c: char| (c as u32) < 0x20 || "\"*/:<>?\\|\u{7F}".contains(c);
    if n.is_empty() || n.encode_utf16().count() > 255 || n.chars().any(bad) || n.ends_with(['.', ' ']) || n.starts_with(' ') {
        return Err(Error::BadName);
    }
    Ok(())
}

fn same(a: &str, b: &str) -> bool {
    a == b || a.chars().flat_map(char::to_lowercase).eq(b.chars().flat_map(char::to_lowercase))
}

fn parse(data: &[u8]) -> Vec<Ent> {
    let mut out = Vec::new();
    let mut long: Vec<u16> = Vec::new();
    let (mut start, mut sum, mut want) = (0, 0u8, 0usize);
    for (i, e) in data.chunks_exact(32).enumerate() {
        if e[0] == 0 { break; }
        if e[0] == 0xE5 { long.clear(); continue; }
        if e[11] & 0x3F == 0x0F {
            let n = (e[0] & 0x1F) as usize;
            if e[0] & 0x40 != 0 && (1..=20).contains(&n) {
                long = vec![0xFFFF; n * 13];
                (start, sum, want) = (i, e[13], n);
            }
            if long.is_empty() || n != want || n == 0 || e[13] != sum { long.clear(); continue; }
            for (k, &o) in LFN.iter().enumerate() { long[(n - 1) * 13 + k] = le16(e, o); }
            want -= 1;
            continue;
        }
        let whole = !long.is_empty() && want == 0 && checksum(&e[..11]) == sum;
        let name = if whole {
            let end = long.iter().position(|&u| u == 0).unwrap_or(long.len());
            String::from_utf16_lossy(&long[..end])
        } else {
            short_name(e)
        };
        long.clear();
        // Volume label, the entries "." and "..".
        if e[11] & 0x08 != 0 || e[0] == b'.' { continue; }
        out.push(Ent {
            name, sfn: e[..11].try_into().unwrap(), attr: e[11],
            cluster: (le16(e, 20) as u32) << 16 | le16(e, 26) as u32, size: le32(e, 28),
            date: le16(e, 24), time: le16(e, 22),
            start: if whole { start } else { i }, slot: i,
        });
    }
    out
}

fn short_name(e: &[u8]) -> String {
    let part = |r: core::ops::Range<usize>, lower: bool| -> String {
        let s: String = e[r.clone()].iter().enumerate()
            .map(|(i, &c)| oem(if r.start + i == 0 && c == 0x05 { 0xE5 } else { c })).collect();
        let s = s.trim_end();
        if lower { s.to_ascii_lowercase() } else { String::from(s) }
    };
    let (b, x) = (part(0..8, e[12] & 0x08 != 0), part(8..11, e[12] & 0x10 != 0));
    if x.is_empty() { b } else { format!("{}.{}", b, x) }
}

/// Short name for `name`: (the name, is it the same as the long one).
fn short(name: &str) -> ([u8; 11], bool) {
    let mut out = [b' '; 11];
    let (b, x) = match name.rsplit_once('.') { Some((b, x)) if !b.is_empty() => (b, x), _ => (name, "") };
    let mut exact = true;
    for (text, from, to) in [(b, 0, 8), (x, 8, 11)] {
        let mut k = from;
        for c in text.chars() {
            if c == ' ' || c == '.' { exact = false; continue; }
            if k == to { exact = false; break; }
            let ok = c.is_ascii_alphanumeric() || "!#$%&'()-@^_`{}~".contains(c);
            let u = if ok { c.to_ascii_uppercase() as u8 } else { b'_' };
            if u as char != c { exact = false; }
            out[k] = u;
            k += 1;
        }
    }
    if out[0] == b' ' { out[0] = b'_'; exact = false; }
    (out, exact)
}

impl<D: Disk> Fat<D> {
    /// Contents of a directory. `keep` must give them back.
    fn load(&mut self, d: u32) -> Result<Vec<u8>> {
        if let Some(i) = self.dirs.iter().position(|(id, _)| *id == d) { return Ok(self.dirs.remove(i).1); }
        if d == 0 {
            let mut data = vec![0u8; self.root_len as usize];
            self.rd(self.root_off, &mut data)?;
            return Ok(data);
        }
        let most = (MAX_DIR_BYTES as u64 / self.cb) as u32;
        let n = self.walk(d, most)?.0 + 1;
        if n > most.max(1) { return Err(Error::Corrupt); }
        let mut data = vec![0u8; n as usize * self.cb as usize];
        self.rd_chain(d, 0, &mut data)?;
        Ok(data)
    }

    fn keep(&mut self, d: u32, data: Vec<u8>) {
        if self.dirs.len() >= MAX_DIRS { self.dirs.remove(0); }
        self.dirs.push((d, data));
    }

    pub(crate) fn forget_dir(&mut self, d: u32) {
        self.dirs.retain(|(id, _)| *id != d);
    }

    pub(crate) fn entries(&mut self, d: u32) -> Result<Vec<Ent>> {
        let data = self.load(d)?;
        let v = parse(&data);
        self.keep(d, data);
        Ok(v)
    }

    pub(crate) fn lookup(&mut self, d: u32, name: &str) -> Result<Option<Ent>> {
        Ok(self.entries(d)?.into_iter().find(|e| same(&e.name, name)))
    }

    /// Write the sectors that hold the entries `slots`.
    fn store(&mut self, d: u32, data: &[u8], slots: core::ops::Range<usize>) -> Result<()> {
        let (lo, hi) = (slots.start * 32 / 512 * 512, (slots.end * 32).div_ceil(512) * 512);
        if d == 0 { self.wr(self.root_off + lo as u64, &data[lo..hi]) } else { self.wr_chain(d, lo as u64, &data[lo..hi]) }
    }

    /// Change entries of a directory in memory and on the disk. After an error the directory
    /// is read again from the disk.
    fn change(&mut self, d: u32, slots: core::ops::Range<usize>, f: impl FnOnce(&mut [u8])) -> Result<()> {
        let mut data = self.load(d)?;
        if slots.end * 32 > data.len() { return Err(Error::Corrupt); }
        f(&mut data[slots.start * 32..slots.end * 32]);
        self.store(d, &data, slots)?;
        self.keep(d, data);
        Ok(())
    }

    /// A short entry with the current time.
    pub(crate) fn raw(&self, sfn: &[u8; 11], attr: u8, cluster: u32, size: u32) -> [u8; 32] {
        let mut e = [0u8; 32];
        e[..11].copy_from_slice(sfn);
        e[11] = attr;
        for (o, v) in [(14, self.time), (16, self.date), (18, self.date), (20, (cluster >> 16) as u16),
                       (22, self.time), (24, self.date), (26, cluster as u16)] {
            e[o..o + 2].copy_from_slice(&v.to_le_bytes());
        }
        e[28..].copy_from_slice(&size.to_le_bytes());
        e
    }

    /// Write cluster, size, attributes and the time of change.
    pub(crate) fn update(&mut self, d: u32, e: &Ent) -> Result<()> {
        let n = self.raw(&e.sfn, if e.is_dir() { e.attr } else { e.attr | 0x20 }, e.cluster, e.size);
        self.change(d, e.slot..e.slot + 1, |s| {
            s[11] = n[11];
            s[18..].copy_from_slice(&n[18..]);
        })
    }

    /// Write another time of change.
    pub(crate) fn stamp(&mut self, d: u32, e: &Ent, date: u16, time: u16) -> Result<()> {
        self.change(d, e.slot..e.slot + 1, |s| {
            s[22..24].copy_from_slice(&time.to_le_bytes());
            s[24..26].copy_from_slice(&date.to_le_bytes());
        })
    }

    pub(crate) fn erase(&mut self, d: u32, e: &Ent) -> Result<()> {
        self.change(d, e.start..e.slot + 1, |s| for x in s.chunks_exact_mut(32) { x[0] = 0xE5 })
    }

    /// The entry ".." of a directory that was moved.
    pub(crate) fn set_parent(&mut self, d: u32, up: u32) -> Result<()> {
        self.change(d, 1..2, |s| {
            s[20..22].copy_from_slice(&((up >> 16) as u16).to_le_bytes());
            s[26..28].copy_from_slice(&(up as u16).to_le_bytes());
        })
    }

    /// Add an entry. The name must not exist and must be allowed.
    pub(crate) fn add(&mut self, d: u32, name: &str, attr: u8, cluster: u32, size: u32) -> Result<()> {
        let mut data = self.load(d)?;
        let taken: Vec<[u8; 11]> = data.chunks_exact(32).take_while(|e| e[0] != 0)
            .filter(|e| e[0] != 0xE5 && e[11] & 0x3F != 0x0F).map(|e| e[..11].try_into().unwrap()).collect();
        let (mut sfn, exact) = short(name);
        if !exact || taken.contains(&sfn) {
            let base = sfn;
            let mut n = 1u32;
            loop {
                let tail = format!("~{}", n);
                let stem = base[..8].iter().position(|&c| c == b' ').unwrap_or(8).min(8 - tail.len());
                sfn[..8].copy_from_slice(b"        ");
                sfn[..stem].copy_from_slice(&base[..stem]);
                sfn[stem..stem + tail.len()].copy_from_slice(tail.as_bytes());
                if !taken.contains(&sfn) { break; }
                n += 1;
                if n > 99_999 { self.keep(d, data); return Err(Error::NoSpace); }
            }
        }

        let mut new: Vec<u8> = Vec::new();
        if !exact || short(name).0 != sfn {
            let mut u: Vec<u16> = name.encode_utf16().collect();
            if u.len() % 13 != 0 { u.push(0); }
            while u.len() % 13 != 0 { u.push(0xFFFF); }
            let n = u.len() / 13;
            for k in (0..n).rev() {
                let mut e = [0u8; 32];
                e[0] = (k + 1) as u8 | if k + 1 == n { 0x40 } else { 0 };
                e[11] = 0x0F;
                e[13] = checksum(&sfn);
                for (i, &o) in LFN.iter().enumerate() { e[o..o + 2].copy_from_slice(&u[k * 13 + i].to_le_bytes()); }
                new.extend_from_slice(&e);
            }
        }
        new.extend_from_slice(&self.raw(&sfn, attr, cluster, size));
        let need = new.len() / 32;

        // Room: freed entries in a row, or the end of the directory.
        let mut run = 0;
        let mut at = None;
        let mut end = data.len() / 32;
        for (i, e) in data.chunks_exact(32).enumerate() {
            if e[0] == 0 { end = i; break; }
            run = if e[0] == 0xE5 { run + 1 } else { 0 };
            if run == need { at = Some(i + 1 - need); break; }
        }
        let (at, tail) = match at {
            Some(a) => (a, 0),
            // One more entry than needed: the new end mark, if there is room behind it.
            None => (end - if end * 32 == data.len() { run } else { 0 }, 1),
        };
        while data.len() < (at + need) * 32 {
            if d == 0 || data.len() + self.cb as usize > MAX_DIR_BYTES { self.keep(d, data); return Err(Error::NoSpace); }
            let last = self.walk(d, u32::MAX)?.1;
            let c = match self.alloc(1, Some(last)) { Ok(c) => c, Err(e) => { self.keep(d, data); return Err(e) } };
            let zero = vec![0u8; self.cb as usize];
            self.wr(self.cluster_off(c), &zero)?;
            self.write_table()?;
            data.extend_from_slice(&zero);
        }
        data[at * 32..(at + need) * 32].copy_from_slice(&new);
        let mut stop = at + need;
        if tail == 1 && stop * 32 < data.len() {
            data[stop * 32..stop * 32 + 32].fill(0);
            stop += 1;
        }
        self.store(d, &data, at..stop)?;
        self.keep(d, data);
        Ok(())
    }
}
