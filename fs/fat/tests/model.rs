// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Random operations against a model in memory, for every kind of table. With `FAT_OUT=<dir>`
//! the images are written there, to be checked with `fsck.vfat -n` and `mdir` (docs/en/disks.md).

use std::collections::BTreeMap;

use oos_fat::{civil_time, dos_time, format, Disk, Error, Fat, Kind, MakeKind};

struct Mem(Vec<u8>);

impl Disk for Mem {
    fn sectors(&self) -> u64 { self.0.len() as u64 / 512 }
    fn read(&mut self, s: u64, b: &mut [u8]) -> bool {
        let o = s as usize * 512;
        if b.len() % 512 != 0 || o + b.len() > self.0.len() { return false; }
        b.copy_from_slice(&self.0[o..o + b.len()]);
        true
    }
    fn write(&mut self, s: u64, b: &[u8]) -> bool {
        let o = s as usize * 512;
        if b.len() % 512 != 0 || o + b.len() > self.0.len() { return false; }
        self.0[o..o + b.len()].copy_from_slice(b);
        true
    }
    fn flush(&mut self) -> bool { true }
}

const CLOCK: (u16, u16) = (0x5D89, 0x6000);

fn new(kind: MakeKind, mib: usize) -> Fat<Mem> {
    let mut m = Mem(vec![0xA5; mib << 20]);
    format(&mut m, kind, "test disk", 2048, 0x1234_5678, CLOCK).unwrap();
    let mut f = Fat::mount(m).unwrap();
    f.set_clock(CLOCK);
    f
}

/// FAT12, which `format` does not make: a 1.44 MB floppy.
fn floppy() -> Fat<Mem> {
    let mut d = vec![0u8; 1440 * 1024];
    d[..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    d[3..11].copy_from_slice(b"MSDOS5.0");
    for (o, v) in [(11, 512u16), (14, 1), (17, 224), (19, 2880), (22, 9), (24, 18), (26, 2), (510, 0xAA55)] {
        d[o..o + 2].copy_from_slice(&v.to_le_bytes());
    }
    (d[13], d[16], d[21], d[38]) = (1, 2, 0xF0, 0x29);
    d[43..62].copy_from_slice(b"NO NAME    FAT12   ");
    for t in [512, 512 + 9 * 512] { d[t..t + 3].copy_from_slice(&[0xF0, 0xFF, 0xFF]); }
    let mut f = Fat::mount(Mem(d)).unwrap();
    f.set_clock(CLOCK);
    f
}

struct Rng(u64);
impl Rng {
    fn next(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 20) as usize % n
    }
    fn data(&mut self, n: usize) -> Vec<u8> { (0..n).map(|_| self.next(256) as u8).collect() }
}

fn save(name: &str, f: Fat<Mem>) {
    if let Ok(d) = std::env::var("FAT_OUT") { std::fs::write(format!("{d}/{name}.img"), &f.into_disk().0).unwrap(); }
}

fn compare(f: &mut Fat<Mem>, files: &BTreeMap<String, Vec<u8>>, dirs: &[&str]) {
    let mut seen = 0;
    for d in dirs {
        for e in f.list(d).unwrap() {
            if e.is_dir { continue; }
            let p = format!("{d}/{}", e.name);
            let want = files.get(&p).unwrap_or_else(|| panic!("{p} should not be there"));
            assert_eq!(e.size, want.len() as u64, "{p}");
            let mut got = vec![0; want.len() + 10];
            assert_eq!(f.read(&p, 0, &mut got).unwrap(), want.len());
            assert!(got[..want.len()] == want[..], "contents of {p}");
            seen += 1;
        }
    }
    assert_eq!(seen, files.len());
}

fn model(name: &str, mut f: Fat<Mem>, seed: u64, most: usize) {
    let mut r = Rng(seed);
    let dirs = ["", "/Music", "/Music/Группа крови", "/a", "/a/deeper directory name"];
    let names = ["A.TXT", "readme.md", "Long name with spaces.tar.gz", "Отчёт за год.docx", "Отчёт за год 2.docx",
                 "Отчёт за год 3.docx", "x", ".profile", "UPPER", "name+plus=1.x", "longname1.txt", "longname2.txt", "13 chars name"];
    for d in &dirs[1..] { f.mkdir(d).unwrap(); }
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for step in 0..4000 {
        let p = format!("{}/{}", dirs[r.next(dirs.len())], names[r.next(names.len())]);
        let len = if r.next(4) == 0 { r.next(most) } else { r.next(3000) };
        match r.next(8) {
            0 | 1 => {
                let d = r.data(len);
                match f.replace(&p, &d) {
                    Ok(()) => { files.insert(p, d); }
                    Err(Error::NoSpace) => { // may have emptied the file or created it
                        let n = f.stat(&p).unwrap().size as usize;
                        files.entry(p).or_default().truncate(n);
                    }
                    Err(e) => panic!("{step}: replace {e:?}"),
                }
            }
            2 | 3 => {
                let d = r.data(len);
                let old = files.get(&p).map_or(0, |v| v.len());
                let off = if r.next(2) == 0 { old } else { r.next(old + 5000) };
                match f.write(&p, off as u64, &d) {
                    Ok(()) => {
                        let v = files.entry(p).or_default();
                        if !d.is_empty() {
                            if v.len() < off + d.len() { v.resize(off + d.len(), 0); }
                            v[off..off + d.len()].copy_from_slice(&d);
                        }
                    }
                    Err(Error::NoSpace) => { if f.stat(&p).is_ok() { files.entry(p).or_default(); } }
                    Err(e) => panic!("{step}: write {e:?}"),
                }
            }
            4 => assert_eq!(f.remove(&p).is_ok(), files.remove(&p).is_some(), "{step}: remove {p}"),
            5 => {
                let q = format!("{}/{}", dirs[r.next(dirs.len())], names[r.next(names.len())]);
                let ok = f.rename(&p, &q);
                match files.remove(&p) {
                    Some(v) => { ok.unwrap(); files.insert(q, v); }
                    None => assert_eq!(ok, Err(Error::NotFound)),
                }
            }
            6 => {
                let n = if r.next(5) == 0 { 0 } else { len };
                match (f.truncate(&p, n as u64), files.get_mut(&p)) {
                    (Ok(()), Some(v)) => v.resize(n, 0),
                    (Err(Error::NoSpace), Some(_)) | (Err(Error::NotFound), None) => {}
                    (e, _) => panic!("{step}: truncate {e:?}"),
                }
            }
            _ => {
                let up: String = p.to_uppercase();
                assert_eq!(f.stat(&up).map(|i| i.size).ok(), files.get(&p).map(|v| v.len() as u64), "{step}: {up}");
            }
        }
        if step % 500 == 0 { compare(&mut f, &files, &dirs); }
    }
    compare(&mut f, &files, &dirs);
    f.flush().unwrap();
    // Again from the disk.
    let mut f = Fat::mount(f.into_disk()).unwrap();
    f.set_clock(CLOCK);
    compare(&mut f, &files, &dirs);
    save(name, Fat::mount(Mem(f.into_disk().0.clone())).unwrap());
}

#[test]
fn fat12() {
    let f = floppy();
    model("fat12", f, 7, 60_000);
}

#[test]
fn fat16() {
    let mut f = new(MakeKind::Fat16, 20);
    assert_eq!(f.statfs().unwrap().kind, Kind::Fat16);
    assert_eq!(f.statfs().unwrap().label, "TEST DISK");
    model("fat16", f, 99, 900_000);
}

#[test]
fn fat32() {
    let mut f = new(MakeKind::Fat32, 40);
    assert_eq!(f.statfs().unwrap().kind, Kind::Fat32);
    model("fat32", f, 12345, 900_000);
}

#[test]
fn writes_beyond_fat_file_size_leave_files_unchanged() {
    let mut f = new(MakeKind::Fat16, 20);
    f.write("/EXISTING.TXT", 0, b"preserved").unwrap();
    let at_limit = u64::from(u32::MAX);
    assert_eq!(f.write("/MISSING.TXT", at_limit, b"x"), Err(Error::TooBig));
    assert!(matches!(f.stat("/MISSING.TXT"), Err(Error::NotFound)));
    assert_eq!(f.write("/EXISTING.TXT", at_limit, b"x"), Err(Error::TooBig));
    let mut got = [0; 9];
    assert_eq!(f.read("/EXISTING.TXT", 0, &mut got).unwrap(), got.len());
    assert_eq!(&got, b"preserved");
}

#[test]
fn many_files_and_back_to_empty() {
    let mut f = new(MakeKind::Fat32, 40);
    let free = f.statfs().unwrap().free;
    for i in 0..1500 { f.replace(&format!("/d/file number {i}.txt"), format!("{i}").as_bytes()).unwrap(); }
    assert_eq!(f.list("/d").unwrap().len(), 1500);
    assert_eq!(f.remove("/d"), Err(Error::NotEmpty));
    let mut b = [0; 8];
    assert_eq!(f.read("/d/FILE NUMBER 1499.txt", 0, &mut b).unwrap(), 4);
    assert_eq!(&b[..4], b"1499");
    for i in 0..1500 { f.remove(&format!("/d/file number {i}.txt")).unwrap(); }
    f.remove("/d").unwrap();
    assert_eq!(f.statfs().unwrap().free, free);
    f.flush().unwrap();
    save("empty", f);
}

#[test]
fn truncate_frees_clusters_and_keeps_times() {
    let mut f = new(MakeKind::Fat16, 20);
    f.replace("/dir/f", &[7; 100_000]).unwrap();
    let free = f.statfs().unwrap().free;
    f.truncate("/dir/f", 10).unwrap();
    assert!(f.statfs().unwrap().free > free);
    f.truncate("/dir/f", 100_000).unwrap();
    assert_eq!(f.statfs().unwrap().free, free);
    let mut b = vec![1; 100_000];
    f.read("/dir/f", 0, &mut b).unwrap();
    assert!(b[..10] == [7; 10] && b[10..].iter().all(|&x| x == 0));
    let when = dos_time(2001, 2, 3, 4, 5, 6);
    for p in ["/dir", "/dir/f"] {
        f.set_mtime(p, when).unwrap();
        let i = f.stat(p).unwrap();
        assert_eq!(civil_time(i.date, i.time), (2001, 2, 3, 4, 5, 6));
    }
    assert_eq!(f.stat("/dir/f").unwrap().size, 100_000);
}

#[test]
fn names_and_moves() {
    let mut f = new(MakeKind::Fat16, 20);
    for n in ["a:b", "a?", "end.", "end ", "", "x|y"] { assert!(f.create(&format!("/{n}")).is_err(), "{n}"); }
    f.replace("/one/two/f.txt", b"hi").unwrap();
    assert_eq!(f.rename("/one", "/one/two/three"), Err(Error::Exists));
    f.rename("/one/two", "/TWO").unwrap();
    f.rename("/TWO", "/Two").unwrap();
    assert_eq!(f.list("/").unwrap().iter().filter(|e| e.name == "Two").count(), 1);
    f.rename("/Two/f.txt", "/Two/F.TXT").unwrap();
    assert_eq!(f.list("/Two").unwrap()[0].name, "F.TXT");
    assert_eq!(f.stat("/Two/f.txt/x").err(), Some(Error::NotDir));
    assert_eq!(f.write("/big", u32::MAX as u64, b"x"), Err(Error::TooBig));
    f.flush().unwrap();
    save("names", f);
}

#[test]
fn rubbish_does_not_panic() {
    let good = new(MakeKind::Fat16, 8).into_disk().0;
    let mut r = Rng(4242);
    for _ in 0..400 {
        let mut d = good.clone();
        for _ in 0..40 { let most = [64, 60_000][r.next(2)]; let at = r.next(most); d[at] = r.next(256) as u8; }
        if let Ok(mut f) = Fat::mount(Mem(d)) {
            let _ = f.list("/");
            let _ = f.replace("/dir/file.txt", &[1; 9000]);
            let _ = f.append("/dir/file.txt", &[2; 9000]);
            let _ = f.read("/dir/file.txt", 0, &mut [0; 20000]);
            let _ = f.remove("/dir/file.txt");
        }
    }
}
