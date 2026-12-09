/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab

Commands for disks (docs/en/disks.md): lsblk, fdisk -l, parted, mkfs, mount, umount, fsck, snap.

A command that would destroy something says what, and works only with `--yes`. A mounted
partition is never changed.
*/

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::drivers::parttab::{self, Label, Part, ALIGN};
use crate::fs::volumes;
use crate::userspace::plum::{self, io};

const FG_OK: u32 = 0x0000FF00;
const FG_DIM: u32 = 0x00AAAAAA;
const FG_HL: u32 = 0x00FFCC00;

fn ok(s: &str) { io::out_c(s, FG_OK); }
fn dim(s: &str) { io::out_c(s, FG_DIM); }

fn fail(who: &str, s: &str) {
    io::err(&format!("{}: {}\n", who, s));
    io::set_status(1);
}

/// `sectors` as "931.5 GiB".
fn size(sectors: u64) -> String {
    let kib = sectors / 2;
    for (unit, n) in [("TiB", 1u64 << 30), ("GiB", 1 << 20), ("MiB", 1 << 10)] {
        if kib >= n { return format!("{}.{} {}", kib / n, kib % n * 10 / n, unit); }
    }
    format!("{} KiB", kib)
}

/// Split off `--yes` / `-y`.
fn take_yes(args: &[String]) -> (Vec<&str>, bool) {
    let yes = |a: &&String| matches!(a.as_str(), "--yes" | "-y");
    (args.iter().filter(|a| !yes(a)).map(|a| a.as_str()).collect(), args.iter().any(|a| yes(&a)))
}

fn disks() -> bool {
    if crate::drivers::disk_count() > 0 { return true; }
    dim("No disks found. USB disks are not supported yet.\n");
    false
}

// ─── lsblk, fdisk ───────────────────────────────────────────────────────────

pub fn run_lsblk(_args: &[String]) {
    if !disks() { return; }
    io::out_c(&format!("{:<14} {:>11}  {:<16} {:<22} {}\n", "NAME", "SIZE", "CONTENTS", "NAME OF PARTITION", "MOUNTED ON"), FG_HL);
    for i in 0..crate::drivers::disk_count() {
        let Some(d) = crate::drivers::disk_info(i) else { continue };
        let t = parttab::table(i);
        let what = match t.label {
            Label::Gpt => "GPT",
            Label::Mbr => "MBR",
            Label::None => parttab::probe(i, 0, d.sectors).unwrap_or("empty"),
        };
        // A disk without partitions can itself be mounted.
        let at = if t.label == Label::None { volumes::in_use(i, 0, d.sectors).unwrap_or_default() } else { String::new() };
        let model = format!("{} {}", crate::drivers::bus_label(d.kind), crate::drivers::model_str(d).trim());
        io::out(&format!("{:<14} {:>11}  {:<16} {:<22} {}\n", crate::drivers::dev_name_for_index(i), size(d.sectors), what, model, at));
        for p in &t.parts {
            let path = parttab::part_path(i, p.num);
            io::out(&format!("  {:<12} {:>11}  {:<16} {:<22} {}\n", &path[5..], size(p.sectors),
                parttab::probe(i, p.start, p.sectors).unwrap_or("empty"), p.name,
                volumes::in_use(i, p.start, p.sectors).unwrap_or_default()));
        }
    }
}

fn print_table(disk: usize) {
    let Some(d) = crate::drivers::disk_info(disk) else { return };
    io::out_c(&format!("Disk {}: ", parttab::disk_path(disk)), FG_HL);
    io::out(&format!("{}, {} sectors of 512 bytes, {}\n", size(d.sectors), d.sectors, crate::drivers::model_str(d).trim()));
    let t = parttab::table(disk);
    match t.label {
        Label::None => {
            dim(&format!("No partition table. `parted {} mklabel gpt` makes one.\n", parttab::disk_path(disk)));
            return;
        }
        Label::Gpt => io::out("Partition table: GPT\n"),
        Label::Mbr => io::out("Partition table: MBR\n"),
    }
    if t.from_backup { io::err("The primary table is damaged; this is the backup copy.\n"); }
    dim(&format!("{:>3}  {:>12}  {:>12}  {:>11}  {:<18} {:<16} {}\n", "No", "First", "Last", "Size", "Type", "Contents", "Name"));
    let mut rows: Vec<(u64, String)> = t.parts.iter().map(|p| (p.start, format!("{:>3}  {:>12}  {:>12}  {:>11}  {:<18} {:<16} {}\n",
        p.num, p.start, p.start + p.sectors - 1, size(p.sectors), p.type_name,
        parttab::probe(disk, p.start, p.sectors).unwrap_or("empty"), p.name))).collect();
    if t.label == Label::Gpt {
        rows.extend(t.free().iter().map(|&(a, n)| (a, format!("{:>3}  {:>12}  {:>12}  {:>11}  {}\n", "-", a, a + n - 1, size(n), "free"))));
    }
    rows.sort();
    for (_, r) in rows { io::out(&r); }
}

pub fn run_fdisk(args: &[String]) {
    if !args.is_empty() && args[0] != "-l" {
        return fail("fdisk", "only `fdisk -l` is supported; `parted` changes partitions");
    }
    if !disks() { return; }
    for i in 0..crate::drivers::disk_count() {
        if i > 0 { io::out("\n"); }
        print_table(i);
    }
}

// ─── parted ─────────────────────────────────────────────────────────────────

fn parted_usage() {
    io::out("parted <disk>                              partitions and free space\n\
             parted <disk> mklabel gpt                  new, empty table\n\
             parted <disk> mkpart <name> [size]         partition in the largest free space\n\
             parted <disk> mkpart <name> <start> <end>  partition at this place\n\
             parted <disk> name <number> <name>         rename\n\
             parted <disk> rm <number>                  remove\n");
    dim("Sizes: 500M, 20G, 1T, 50%. Example: parted /dev/sdb mkpart data 20G\n");
}

/// "20G", "512MiB", "50%", "2048s" in sectors; a bare number is MiB.
fn parse_size(s: &str, whole: u64) -> Option<u64> {
    let cut = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let n: u64 = s[..cut].parse().ok()?;
    let mul = match s[cut..].to_ascii_uppercase().as_str() {
        "%" => return if n <= 100 { Some((whole as u128 * n as u128 / 100) as u64) } else { None },
        "S" => 1,
        "K" | "KB" | "KIB" => 2,
        "" | "M" | "MB" | "MIB" => 2048,
        "G" | "GB" | "GIB" => 2048 << 10,
        "T" | "TB" | "TIB" => 2048 << 20,
        _ => return None,
    };
    n.checked_mul(mul)
}

pub fn run_parted(args: &[String]) {
    let (a, yes) = take_yes(args);
    let Some(dev) = a.first() else {
        if !disks() { return; }
        for i in 0..crate::drivers::disk_count() { print_table(i); io::out("\n"); }
        parted_usage();
        return;
    };
    let disk = match parttab::find(dev) {
        Some((d, None)) => d,
        Some((d, Some(_))) => return fail("parted", &format!("{} is a partition; name the disk: {}", dev, parttab::disk_path(d))),
        None => return fail("parted", &format!("{}: no such disk (see `lsblk`)", dev)),
    };
    let path = parttab::disk_path(disk);
    let whole = crate::drivers::disk_info(disk).map_or(0, |d| d.sectors);
    let table = parttab::table(disk);
    let part = |n: &str| n.parse().ok().and_then(|n: u32| table.parts.iter().find(|p| p.num == n));
    match a[1..] {
        [] | ["print"] => return print_table(disk),
        ["mklabel", "gpt"] => {
            if let Some(d) = volumes::in_use(disk, 0, whole) { return fail("parted", &format!("{} is in use: a partition is mounted on {}", path, d)); }
            let old = parttab::probe(disk, 0, whole);
            if !yes && (table.label != Label::None || old.is_some()) {
                print_table(disk);
                return fail("parted", &format!("everything on {} will be lost. To go on: parted {} mklabel gpt --yes", path, path));
            }
            if let Err(e) = parttab::make_gpt(disk) { return fail("parted", e); }
            ok(&format!("{} has a new GPT.\n", path));
            dim(&format!("Next: parted {} mkpart data\n", path));
        }
        ["mkpart", name, ref place @ ..] if place.len() <= 2 => {
            let sizes: Option<Vec<u64>> = place.iter().map(|s| parse_size(s, whole)).collect();
            let Some(sizes) = sizes else { return fail("parted", "cannot read the size (500M, 20G, 50%)") };
            if name.parse::<u64>().is_ok() { return fail("parted", "the name comes first: mkpart <name> [size]"); }
            let (start, end) = if let [s, e] = sizes[..] {
                // 0% and 100% mean the first and the last usable place.
                (s.max(table.first).div_ceil(ALIGN) * ALIGN, e.min(table.end) / ALIGN * ALIGN)
            } else {
                let Some((s, n)) = table.free().into_iter().max_by_key(|f| f.1) else {
                    return fail("parted", if table.label == Label::Gpt { "no free space" } else { "the disk has no GPT; make one with `mklabel gpt`" });
                };
                let want = sizes.first().map_or(n, |w| w / ALIGN * ALIGN);
                if want > n { return fail("parted", &format!("the largest free space is {}", size(n))); }
                (s, s + want)
            };
            if end <= start { return fail("parted", "the partition would be smaller than 1 MiB"); }
            match parttab::add(disk, name, start, end - start) {
                Ok(n) => {
                    let p = parttab::part_path(disk, n);
                    ok(&format!("{}: {}\n", p, size(end - start)));
                    dim(&format!("Next: mkfs {}\n", p));
                }
                Err(e) => fail("parted", e),
            }
        }
        ["name", n, name] => {
            let Some(p) = part(n) else { return fail("parted", "there is no partition with this number") };
            if volumes::in_use(disk, p.start, p.sectors).as_deref() == Some("/") { return fail("parted", "this partition holds the running system"); }
            match parttab::rename(disk, p.num, name) { Ok(()) => ok("Renamed.\n"), Err(e) => fail("parted", e) }
        }
        ["rm", n] => {
            let Some(p) = part(n) else { return fail("parted", "there is no partition with this number") };
            let dev = parttab::part_path(disk, p.num);
            if let Some(d) = volumes::in_use(disk, p.start, p.sectors) { return fail("parted", &format!("{} is mounted on {}", dev, d)); }
            if let (Some(k), false) = (parttab::probe(disk, p.start, p.sectors), yes) {
                return fail("parted", &format!("{} ({}, {}) holds {}. To remove it: parted {} rm {} --yes", dev, size(p.sectors), describe(p), k, path, p.num));
            }
            match parttab::remove(disk, p.num) { Ok(()) => ok(&format!("{} removed.\n", dev)), Err(e) => fail("parted", e) }
        }
        _ => {
            parted_usage();
            io::set_status(2);
        }
    }
}

fn describe(p: &Part) -> String {
    if p.name.is_empty() { p.type_name.into() } else { format!("\"{}\"", p.name) }
}

// ─── mkfs ───────────────────────────────────────────────────────────────────

/// Partition named on the command line: (disk, partition, its path).
fn partition(who: &str, dev: &str) -> Option<(usize, Part, String)> {
    let Some((disk, num)) = parttab::find(dev) else {
        fail(who, &format!("{}: no such disk or partition (see `lsblk`)", dev));
        return None;
    };
    let t = parttab::table(disk);
    let path = parttab::disk_path(disk);
    let Some(num) = num else {
        if t.label == Label::None {
            if let (Some(k), Some(d)) = (parttab::probe(disk, 0, t.end), crate::drivers::disk_info(disk)) {
                // A disk without partitions: one volume from the first sector on.
                if who == "mount" && k != parttab::UNKNOWN {
                    return Some((disk, Part { num: 0, start: 0, sectors: d.sectors, type_name: "", name: String::new() }, path));
                }
            }
            fail(who, &format!("{} has no partitions. Make one: parted {} mklabel gpt, then parted {} mkpart data", path, path, path));
        } else {
            fail(who, &format!("{} is a whole disk; name a partition of it (see `lsblk`)", path));
        }
        return None;
    };
    match t.parts.into_iter().find(|p| p.num == num) {
        Some(p) if p.type_name != "extended" => Some((disk, p, parttab::part_path(disk, num))),
        _ => {
            fail(who, &format!("{}: there is no such partition (see `lsblk`)", dev));
            None
        }
    }
}

pub fn run_mkfs(args: &[String]) {
    let (mut a, yes) = take_yes(args);
    let mut kind = "aeternafs";
    if let Some(i) = a.iter().position(|x| *x == "-t") {
        if i + 1 >= a.len() { return fail("mkfs", "which kind? -t aeternafs, -t fat32, -t fat16 or -t fat"); }
        kind = a[i + 1];
        a.drain(i..i + 2);
    }
    let fat = match kind {
        "aeternafs" => None,
        "fat" | "vfat" => Some(None),
        "fat32" => Some(Some(oos_fat::MakeKind::Fat32)),
        "fat16" => Some(Some(oos_fat::MakeKind::Fat16)),
        k => return fail("mkfs", &format!("{}: cannot make this; there are aeternafs, fat32, fat16 and fat", k)),
    };
    let (dev, label) = match a[..] {
        [d] => (d, ""),
        [d, l] => (d, l),
        _ => {
            io::out("mkfs [-t aeternafs|fat32|fat16|fat] <partition> [label]\n");
            dim("AeternaFS is for ospab.os, FAT32 for disks that Windows and others read too.\n");
            return io::set_status(2);
        }
    };
    let Some((disk, p, path)) = partition("mkfs", dev) else { return };
    if let Some(d) = volumes::in_use(disk, p.start, p.sectors) {
        return fail("mkfs", &if d == "/" { format!("{} holds the running system", path) } else { format!("{} is mounted on {}", path, d) });
    }
    if let (Some(k), false) = (parttab::probe(disk, p.start, p.sectors), yes) {
        return fail("mkfs", &format!("{} ({}, {}) holds {}; all of it will be lost. To go on, repeat the command with --yes",
            path, size(p.sectors), describe(&p), k));
    }
    // No trace of the old contents, or the next `mount` could take them for real.
    let zero = alloc::vec![0u8; 64 * 1024];
    for at in (0..p.sectors.min(2048)).step_by(128) {
        let n = (p.sectors - at).min(128);
        if !crate::drivers::write(disk, p.start + at, n as u32, &zero[..n as usize * 512]) { return fail("mkfs", "the disk does not take writes"); }
    }
    let (name, kind) = match fat {
        Some(k) => match volumes::make_fat(disk, p.start, p.sectors, k, label) {
            Ok(oos_fat::MakeKind::Fat16) => ("FAT16", &parttab::MSDATA),
            Ok(_) => ("FAT32", &parttab::MSDATA),
            Err(e) => return fail("mkfs", &e),
        },
        None => match crate::fs::aeternafs::mkfs(disk, p.start, p.sectors, label) {
            Ok(()) => (parttab::AETERNA, &parttab::LINUX),
            Err(e) => return fail("mkfs", &format!("{}", e)),
        },
    };
    if parttab::table(disk).label == Label::Gpt {
        if let Err(e) = parttab::set_type(disk, p.num, kind) { fail("mkfs", e); }
    }
    ok(&format!("{}: new {} volume, {}\n", path, name, size(p.sectors)));
    dim(&format!("Next: mount {}\n", path));
}

// ─── mount, umount ──────────────────────────────────────────────────────────

pub fn run_mount(args: &[String]) {
    let ro = args.iter().any(|a| a == "-r");
    let a: Vec<&str> = args.iter().map(|a| a.as_str()).filter(|a| *a != "-r").collect();
    let dev = match a[..] {
        [] => return show_mounts(),
        [d] | [d, _] if !d.starts_with('-') => d,
        _ => {
            io::out("mount                              what is mounted\n\
                     mount [-r] <partition> [directory] mount it, -r: read only\n");
            return io::set_status(2);
        }
    };
    let Some((disk, p, path)) = partition("mount", dev) else { return };
    let dir = match a.get(1) {
        Some(d) => {
            let d = plum::resolve_path(d);
            if d.len() > 1 { String::from(d.trim_end_matches('/')) } else { String::from(&d[..]) }
        }
        None => format!("/mnt/{}", &path[5..]),
    };
    match volumes::mount(&path, disk, p.start, p.sectors, &dir, ro) {
        Ok(()) => ok(&format!("{} is mounted on {}{}\n", path, dir, if ro { ", read only" } else { "" })),
        Err(e) => fail("mount", &e),
    }
}

fn show_mounts() {
    let root = crate::fs::aeternafs::root_volume_info();
    io::out(&match root {
        Some(v) => format!("{:<16} on {:<20} aeternafs, {} free of {}\n", parttab::disk_path(v.disk), "/", size(v.free_blocks * 8), size(v.total_blocks * 8)),
        None => format!("{:<16} on {:<20} changes are lost at power-off\n", "memory", "/"),
    });
    for m in volumes::mounted() {
        let u = m.usage().map_or(String::new(), |u| format!("{}, {} free of {}{}", u.fs, size(u.free / 512), size(u.total / 512),
            if u.label.is_empty() { String::new() } else { format!(", \"{}\"", u.label) }));
        io::out(&format!("{:<16} on {:<20} {}{}\n", m.device, m.dir, u, if m.read_only { ", read only" } else { "" }));
    }
}

pub fn run_umount(args: &[String]) {
    let [what] = args else {
        io::out("umount <directory or partition>\n");
        return io::set_status(2);
    };
    let dev = parttab::find(what).map(|(d, n)| n.map_or_else(|| parttab::disk_path(d), |n| parttab::part_path(d, n)));
    let what = dev.unwrap_or_else(|| {
        let p = plum::resolve_path(what);
        String::from(if p.len() > 1 { p.trim_end_matches('/') } else { &p[..] })
    });
    match volumes::unmount(&what, plum::cwd()) {
        Ok(dev) => ok(&format!("{} is unmounted; it is safe to remove it.\n", dev)),
        Err(e) => fail("umount", &e),
    }
}

// ─── fsck, snap ─────────────────────────────────────────────────────────────

fn root_volume(who: &str) -> Option<&'static crate::fs::aeternafs::AeFs> {
    let v = crate::fs::aeternafs::root_volume();
    if v.is_none() { fail(who, "the system does not run from a disk (live system or no AETERNA partition)"); }
    v
}

/// `fsck [--deep]`: commit pending changes, then check the volume of `/`.
pub fn run_fsck(args: &[String]) {
    let deep = args.iter().any(|a| a == "--deep" || a == "-d");
    let Some(v) = root_volume("fsck") else { return };
    io::out(if deep { "Checking the volume, reading every data page...\n" } else { "Checking the volume...\n" });
    match v.fsck(deep) {
        Ok(r) => {
            io::out(&format!(
                "  trees {}  nodes {}  inodes {} ({} dirs, {} files, {} symlinks)\n  data blocks {}  free blocks {}  snapshots {}\n",
                r.trees, r.nodes, r.inodes, r.dirs, r.files, r.symlinks, r.data_blocks, r.free_blocks, r.snapshots));
            if r.is_ok() { return ok("Clean: no errors found.\n"); }
            fail("fsck", &format!("{} error(s):", r.errors.len()));
            for e in r.errors.iter().take(20) { io::err(&format!("  {}\n", e)); }
        }
        Err(e) => fail("fsck", &format!("{}", e)),
    }
}

/// `snap create|list|delete [name]` on the volume of `/`.
pub fn run_snap(args: &[String]) {
    let a: Vec<&str> = args.iter().map(|a| a.as_str()).collect();
    let Some(v) = root_volume("snap") else { return };
    let done = match a[..] {
        [] | ["list"] | ["ls"] => match v.snapshot_list() {
            Ok(l) if l.is_empty() => return dim("no snapshots\n"),
            Ok(l) => {
                io::out("  ID  GENERATION  NAME\n");
                for s in l { io::out(&format!("  {:<3} {:<11} {}\n", s.id, s.gen, s.name)); }
                return;
            }
            Err(e) => Err(e),
        },
        ["create", n] => v.snapshot_create(n).map(|_| "Snapshot created.\n"),
        ["delete" | "rm", n] => v.snapshot_delete(n).map(|_| "Snapshot deleted.\n"),
        _ => return fail("snap", "usage: snap create <name> | snap list | snap delete <name>"),
    };
    match done { Ok(s) => ok(s), Err(e) => fail("snap", &format!("{}", e)) }
}
