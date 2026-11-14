/*
 * Installer — "Custom partitioning (advanced)".
 *
 * A partition editor for the GPT of one disk. All edits (create, delete, choose the ESP and the
 * AETERNA partition, format, BIOS loader) are kept in memory; the final review lists every write
 * with its sectors and asks for "yes". Execution reuses the alongside machinery: the sector
 * overlay `Ov`, the FAT32 reader/writer `Fat`, the guarded `Writer`, the saved-layer provisioning
 * and the read-back verification.
 *
 *   ESP "keep"    existing FAT32 ESP, files go to \EFI\ospab (like "alongside"), UEFI only
 *   ESP "format"  FAT32 is created, \EFI\BOOT\BOOTX64.EFI + /boot (like "erase"), UEFI and BIOS
 *   AETERNA       GPT type 0FC63DAF + name "AETERNA", identity sector + saved layer
 *   BIOS loader   needs a BIOS boot partition and a formatted ESP: MBR boot code + stage 2
 *
 * Writing order: ESP data, ESP metadata, AETERNA, stage 2, GPT (backup first), MBR last.
 */

use super::*;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

const NAME_BOOT: &[u8; 11] = b"BOOT       ";
const NAME_BX64: &[u8; 11] = b"BOOTX64 EFI";
const MIN_ESP_FMT: u64 = 64 * 2048;
const BIOS_MIN: u64 = 256;
const AET_NAME: &str = "AETERNA";

fn fmt_secs(s: u64) -> String { if s < 2048 * 4 { format!("{} KiB", s / 2) } else { fmt_sectors(s) } }

// ── Partition model ──────────────────────────────────────────────────────────
#[derive(Clone)]
struct EPart {
    slot: Option<usize>,       // existing GPT slot (None = created in this session)
    type_guid: [u8; 16],
    start: u64,
    end: u64,
    name: String,
    orig_type: [u8; 16],
    orig_name: String,
}
impl EPart {
    fn sectors(&self) -> u64 { self.end - self.start + 1 }
    fn is_esp(&self) -> bool { self.type_guid == ESP_GUID }
    fn is_bios(&self) -> bool { self.type_guid == BIOS_BOOT_GUID }
    fn is_aet(&self) -> bool { self.type_guid == LINUX_GUID && self.name == AET_NAME }
    fn retagged(&self) -> bool { self.slot.is_some() && (self.type_guid != self.orig_type || self.name != self.orig_name) }
    fn to_part(&self) -> Part { Part { slot: self.slot.unwrap_or(0), type_guid: self.type_guid, start: self.start, end: self.end, name: self.name.clone() } }
}

struct Edit {
    parts: Vec<EPart>,
    deleted: Vec<EPart>,
    fresh: bool,
    esp_key: Option<u64>,
    esp_format: bool,
    aet_key: Option<u64>,
    bios_loader: bool,
}

impl Edit {
    fn new(d: &VDisk, g: &Gpt, fresh: bool) -> Edit {
        let mut parts: Vec<EPart> = g.parts.iter().map(|p| EPart {
            slot: Some(p.slot), type_guid: p.type_guid, start: p.start, end: p.end, name: p.name.clone(),
            orig_type: p.type_guid, orig_name: p.name.clone(),
        }).collect();
        parts.sort_by_key(|p| p.start);
        let mut e = Edit { parts, deleted: Vec::new(), fresh, esp_key: None, esp_format: false, aet_key: None, bios_loader: false };
        // The only FAT32 ESP is the default boot partition.
        let esps: Vec<&EPart> = e.parts.iter().filter(|p| p.is_esp()).collect();
        if esps.len() == 1 && parse_fat(d.index, &esps[0].to_part()).is_ok() {
            e.esp_key = Some(esps[0].start);
        }
        e
    }
    fn esp(&self) -> Option<&EPart> { let k = self.esp_key?; self.parts.iter().find(|p| p.start == k) }
    fn aet(&self) -> Option<&EPart> { let k = self.aet_key?; self.parts.iter().find(|p| p.start == k) }
    fn esp_formats(&self) -> bool { self.esp().map_or(false, |e| e.slot.is_none() || self.esp_format) }
    fn touched(&self) -> bool { self.fresh || !self.deleted.is_empty() || self.parts.iter().any(|p| p.slot.is_none() || p.retagged()) || self.bios_loader }
}

enum Tbl { Gpt(Gpt), Blank(String), Mbr(Vec<String>), Bad(String) }

fn fresh_gpt(d: &VDisk) -> Gpt {
    let last = d.sectors - 1;
    let mut hdr = [0u8; 512];
    hdr[0..8].copy_from_slice(b"EFI PART");
    w32(&mut hdr, 8, 0x0001_0000); w32(&mut hdr, 12, 92);
    w64(&mut hdr, 24, 1); w64(&mut hdr, 32, last); w64(&mut hdr, 40, 34); w64(&mut hdr, 48, d.sectors - 34);
    hdr[56..72].copy_from_slice(&rand_guid(&[0u8; 16]));
    w64(&mut hdr, 72, 2); w32(&mut hdr, 80, 128); w32(&mut hdr, 84, 128);
    let mut bak = hdr;
    w64(&mut bak, 24, last); w64(&mut bak, 32, 1); w64(&mut bak, 72, d.sectors - 33);
    Gpt { first_usable: 34, last_usable: d.sectors - 34, n_ent: 128, ent_sz: 128, ent_lba: 2, bak_ent_lba: d.sectors - 33,
          bak_hdr_lba: last, hdr, bak_hdr: bak, entries: alloc::vec![0u8; 128 * 128], parts: Vec::new() }
}

fn probe_fs(disk: usize, start: u64) -> &'static str {
    let mut s = [0u8; 512];
    if !disk_read(disk, start, 1, &mut s) { return ""; }
    if &s[3..11] == b"NTFS    " { return "NTFS (Windows)"; }
    if &s[3..11] == b"-FVE-FS-" { return "BitLocker (Windows)"; }
    if &s[3..11] == b"EXFAT   " { return "exFAT"; }
    if &s[82..90] == b"FAT32   " { return "FAT32"; }
    if &s[54..59] == b"FAT16" { return "FAT16"; }
    if &s[0..4] == b"XFSB" { return "XFS (Linux)"; }
    if &s[0..6] == b"LUKS\xba\xbe" { return "LUKS (Linux)"; }
    if &s[0..8] == b"AETERNA " { return "AETERNA"; }
    if disk_read(disk, start + 2, 1, &mut s) && s[56] == 0x53 && s[57] == 0xEF { return "ext2/3/4 (Linux)"; }
    if disk_read(disk, start + 128, 1, &mut s) && &s[64..72] == b"_BHRfS_M" { return "Btrfs (Linux)"; }
    ""
}

fn is_other_os(fs: &str, tg: &[u8; 16]) -> bool {
    let tn = type_name(tg);
    fs.contains("Windows") || fs.contains("Linux") || tn.contains("Windows") || tn.contains("Microsoft") || tn.contains("Linux")
}

fn probe_table(d: &VDisk) -> Tbl {
    let mut mbr = [0u8; 512];
    let mut hdr = [0u8; 512];
    if !disk_read(d.index, 0, 1, &mut mbr) || !disk_read(d.index, 1, 1, &mut hdr) {
        return Tbl::Bad(String::from("Cannot read the start of the disk."));
    }
    if &hdr[0..8] == b"EFI PART" {
        return match parse_gpt(d) { Ok(g) => Tbl::Gpt(g), Err(e) => Tbl::Bad(e) };
    }
    let has_sig = mbr[510] == 0x55 && mbr[511] == 0xAA;
    if has_sig && (0..4).any(|i| mbr[446 + i * 16 + 4] != 0) {
        let mut v = Vec::new();
        for i in 0..4 {
            let e = &mbr[446 + i * 16..446 + i * 16 + 16];
            if e[4] == 0 { continue; }
            v.push(format!("#{}  type 0x{:02X}  LBA {}  {}  {}", i + 1, e[4], rd32(e, 8), fmt_secs(rd32(e, 12) as u64),
                if e[0] == 0x80 { "active" } else { "" }));
        }
        return Tbl::Mbr(v);
    }
    let fs = probe_fs(d.index, 0);
    Tbl::Blank(String::from(fs))
}

// ── Free space ───────────────────────────────────────────────────────────────
#[derive(Clone, Copy)]
struct Gap { raw_s: u64, raw_e: u64, a: u64, b: u64 }
impl Gap { fn visible(&self) -> bool { self.b > self.a } }

fn gaps(ed: &Edit, g: &Gpt) -> Vec<Gap> {
    let mut v: Vec<(u64, u64)> = ed.parts.iter().map(|p| (p.start, p.end)).collect();
    v.sort();
    let mut out = Vec::new();
    let mut cur = g.first_usable;
    let mut push = |s: u64, e: u64| {
        let a = (s + ALIGN - 1) / ALIGN * ALIGN;
        let b = (e + 1) / ALIGN * ALIGN;
        out.push(Gap { raw_s: s, raw_e: e, a, b });
    };
    for (s, e) in v {
        if s > cur { push(cur, s - 1); }
        if e + 1 > cur { cur = e + 1; }
    }
    if cur <= g.last_usable { push(cur, g.last_usable); }
    out
}

/// Where a BIOS boot partition goes inside `gap`: LBA 34..2047 when it is free, else 1 MiB aligned.
fn bios_spot(gap: &Gap) -> Option<(u64, u64)> {
    if gap.raw_s <= 34 && gap.raw_e >= 2047 { return Some((gap.raw_s, 2047)); }
    if gap.b > gap.a && gap.b - gap.a >= ALIGN { return Some((gap.a, gap.a + ALIGN - 1)); }
    None
}

// ── Partition kinds ──────────────────────────────────────────────────────────
const KIND_ESP: usize = 0;
const KIND_AET: usize = 1;
const KIND_BIOS: usize = 2;
const KINDS: [&str; 8] = ["EFI System", "AETERNA data", "BIOS boot", "Linux filesystem", "Linux swap", "Linux LVM", "Linux /home", "Microsoft basic data"];

fn kind_guid(k: usize) -> ([u8; 16], &'static str) {
    match k {
        0 => (ESP_GUID, "EFI System"),
        1 => (LINUX_GUID, AET_NAME),
        2 => (BIOS_BOOT_GUID, "BIOS boot"),
        3 => (LINUX_GUID, "Linux"),
        4 => (guid(0x0657FD6D, 0xA4AB, 0x43C4, [0x84, 0xE5, 0x09, 0x33, 0xC8, 0x4B, 0x4F, 0x4F]), "swap"),
        5 => (guid(0xE6D6D379, 0xF507, 0x44C2, [0xA2, 0x3C, 0x23, 0x8F, 0x2A, 0x3D, 0xF9, 0x28]), "lvm"),
        6 => (guid(0x933AC7E1, 0x2EB4, 0x4F13, [0xB8, 0x44, 0x0E, 0x14, 0xE2, 0xAE, 0xF9, 0x15]), "home"),
        _ => (guid(0xEBD0A0A2, 0xB9E5, 0x4433, [0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7]), "Basic data"),
    }
}

/// "512", "512M", "2G", "1.5GiB"; empty or "all" = whole gap (None).
fn parse_size(s: &str) -> Option<Option<u64>> {
    let s = s.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("all") { return Some(None); }
    let b = s.as_bytes();
    let mut i = 0usize;
    let mut int = 0u64;
    while i < b.len() && b[i].is_ascii_digit() { int = int * 10 + (b[i] - b'0') as u64; i += 1; }
    if i == 0 { return None; }
    let mut frac = 0u64;
    if i < b.len() && b[i] == b'.' {
        i += 1;
        if i < b.len() && b[i].is_ascii_digit() { frac = (b[i] - b'0') as u64; i += 1; } else { return None; }
    }
    let rest = &s[i..];
    let unit = if rest.is_empty() || rest.eq_ignore_ascii_case("m") || rest.eq_ignore_ascii_case("mib") { 1 }
               else if rest.eq_ignore_ascii_case("g") || rest.eq_ignore_ascii_case("gib") { 1024 }
               else { return None; };
    let mib_x10 = (int * 10 + frac) * unit;
    Some(Some(mib_x10 * ALIGN / 10))
}

fn add_part(ed: &mut Edit, g: &Gpt, gap: &Gap, kind: usize, size: Option<u64>) -> Result<(), String> {
    if ed.parts.len() >= g.n_ent { return Err(String::from("The GPT has no free partition entry.")); }
    let (start, end) = if kind == KIND_BIOS {
        bios_spot(gap).ok_or_else(|| String::from("This free space is too small for a BIOS boot partition (1 MiB)."))?
    } else {
        let total = gap.b.saturating_sub(gap.a);
        let sz = match size { None => total, Some(s) => (s / ALIGN) * ALIGN };
        let min = match kind { KIND_ESP => MIN_ESP_FMT, KIND_AET => MIN_NEW_SECTORS, _ => ALIGN };
        if sz < min { return Err(format!("{}: {} {}", tr("Too small"), tr("at least"), fmt_secs(min))); }
        if sz > total { return Err(String::from(tr("The size does not fit the free space."))); }
        (gap.a, gap.a + sz - 1)
    };
    let (tg, name) = kind_guid(kind);
    ed.parts.push(EPart { slot: None, type_guid: tg, start, end, name: String::from(name), orig_type: tg, orig_name: String::from(name) });
    ed.parts.sort_by_key(|p| p.start);
    if kind == KIND_ESP && ed.esp_key.is_none() { ed.esp_key = Some(start); ed.esp_format = true; }
    if kind == KIND_AET && ed.aet_key.is_none() { ed.aet_key = Some(start); }
    Ok(())
}

fn delete_part(ed: &mut Edit, idx: usize) {
    let p = ed.parts.remove(idx);
    if ed.esp_key == Some(p.start) { ed.esp_key = None; }
    if ed.aet_key == Some(p.start) { ed.aet_key = None; }
    if p.slot.is_some() { ed.deleted.push(p); }
}

// ── ESP directory listing (for warnings) ─────────────────────────────────────
fn efi_dirs(d: &VDisk, p: &Part) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(fat) = parse_fat(d.index, p) else { return out };
    let ov = Ov::new(d.index);
    let Ok(Some(h)) = fat.dir_find(&ov, fat.root, NAME_EFI) else { return out };
    if !h.is_dir { return out; }
    let Ok(chain) = fat.chain(&ov, h.cluster) else { return out };
    'o: for c in chain {
        for s in 0..fat.spc as u64 {
            let Ok(sec) = ov.read(fat.clus_lba(c) + s) else { break 'o };
            for e in 0..16 {
                let ent = &sec[e * 32..e * 32 + 32];
                if ent[0] == 0 { break 'o; }
                if ent[0] == 0xE5 || ent[0] == b'.' || ent[11] & 0x0F == 0x0F || ent[11] & 0x10 == 0 { continue; }
                let n: String = ent[0..11].iter().map(|&b| b as char).collect();
                out.push(String::from(n.trim_end()));
            }
        }
    }
    out
}

// ── Validation ───────────────────────────────────────────────────────────────
/// (is_error, text)
fn validate(d: &VDisk, g: Option<&Gpt>, ed: &Edit, img: &Images) -> Vec<(bool, String)> {
    let mut v: Vec<(bool, String)> = Vec::new();
    let Some(g) = g else {
        v.push((true, String::from(tr("The disk has no partition table. Press G to create a GPT."))));
        return v;
    };
    match ed.esp() {
        None => v.push((true, String::from(tr("No ESP chosen: create an EFI System partition or press E on one.")))),
        Some(e) => {
            if !ed.esp_formats() {
                match parse_fat(d.index, &e.to_part()) {
                    Ok(_) => v.push((false, format!("{} #{}: {} \\EFI\\ospab, {}.", tr("ESP"), e.slot.map_or(0, |s| s + 1), tr("kept, files go to"), tr("UEFI boot only")))),
                    Err(er) => v.push((true, format!("{}: {}. {}", tr("The ESP cannot be reused"), er, tr("Press F to format it.")))),
                }
            } else {
                if e.sectors() < MIN_ESP_FMT { v.push((true, String::from(tr("A formatted ESP needs at least 64 MiB.")))); }
                if let Some(s) = e.slot {
                    let dirs = efi_dirs(d, &e.to_part());
                    let list: Vec<String> = dirs.into_iter().filter(|n| n != "BOOT" && n != "OSPAB").collect();
                    if list.is_empty() { v.push((false, format!("{} #{} {}", tr("Existing ESP"), s + 1, tr("will be formatted: its files are erased.")))); }
                    else { v.push((false, format!("{} #{} {}: \\EFI\\{}. {}", tr("Formatting ESP"), s + 1, tr("erases"), list.join(", \\EFI\\"), tr("Those systems stop booting.")))); }
                }
            }
        }
    }
    match ed.aet() {
        None => v.push((true, String::from(tr("No AETERNA partition chosen: create one (type AETERNA data) or press A on one.")))),
        Some(a) => {
            if a.sectors() < MIN_NEW_SECTORS { v.push((true, String::from(tr("The AETERNA partition needs at least 64 MiB.")))); }
            if a.retagged() {
                let fs = probe_fs(d.index, a.start);
                v.push((false, format!("{} #{} ({}) {}", tr("Existing partition"), a.slot.map_or(0, |s| s + 1), if fs.is_empty() { tr("unknown content") } else { fs }, tr("becomes AETERNA: its first 8 MiB are overwritten."))));
            }
        }
    }
    for p in &ed.parts {
        if p.is_aet() && Some(p.start) != ed.aet_key {
            v.push((true, format!("{} #{} {}", tr("Another partition named AETERNA exists:"), p.slot.map_or(0, |s| s + 1), tr("delete it or press A on it."))));
        }
    }
    for p in &ed.deleted {
        let fs = probe_fs(d.index, p.start);
        if is_other_os(fs, &p.orig_type) {
            v.push((false, format!("{} #{} ({}, {}) {}", tr("Deleted partition"), p.slot.map_or(0, |s| s + 1), type_name(&p.orig_type), if fs.is_empty() { "-" } else { fs }, tr("- that system will not start."))));
        }
    }
    let bios_part = ed.parts.iter().find(|p| p.is_bios());
    if ed.bios_loader {
        if img.bios.is_empty() { v.push((true, String::from(tr("This medium has no BIOS loader.")))); }
        match bios_part {
            None => v.push((true, String::from(tr("The BIOS loader needs a BIOS boot partition (press B).")))),
            Some(b) => {
                let need = ((img.bios.len().saturating_sub(0x800) + 511) / 512) as u64;
                if b.sectors() < need.max(BIOS_MIN) { v.push((true, String::from(tr("The BIOS boot partition is too small for the loader.")))); }
            }
        }
        if !ed.esp_formats() { v.push((true, String::from(tr("The BIOS loader needs a formatted ESP: BIOS reads /boot of it (press F).")))); }
        if !ed.fresh {
            let mut m = [0u8; 512];
            if disk_read(d.index, 0, 1, &mut m) && m[..0x40].iter().any(|&b| b != 0) && m[..0x40] != img.bios[..0x40.min(img.bios.len())] {
                v.push((false, String::from(tr("The MBR boot code of this disk is replaced: other BIOS loaders (GRUB, ...) stop booting."))));
            }
        }
    } else {
        v.push((false, String::from(tr("No BIOS loader: the disk boots in UEFI mode only. Press B to add BIOS boot."))));
    }
    v
}

// ── Plan ─────────────────────────────────────────────────────────────────────
struct CPlan {
    parts: Vec<EPart>,                // final table, slots assigned
    deleted: Vec<EPart>,
    changed_slots: Vec<usize>,
    new_starts: Vec<u64>,
    entries: Vec<u8>,
    gpt_writes: Vec<(u64, [u8; 512], &'static str)>,
    mbr: Option<[u8; 512]>,
    esp: EPart,
    esp_format: bool,
    fat: Fat,
    ov: Ov,
    zero_fat: Option<(u64, u64)>,
    files: Vec<FileJob>,
    paths: Vec<Vec<&'static [u8; 11]>>,
    aet: EPart,
    identity: [u8; 512],
    wipe: (u64, u64),
    bios: Option<(u64, u64)>,           // (start LBA, stage-2 sectors)
    tree: alloc::collections::BTreeMap<String, ospab_os::fs::ramfs::RamNode>,
    store_est: usize,
    listing: Vec<(String, &'static str)>,
    pkg_names: Vec<String>,
    allowed: Vec<(u64, u64)>,
    total_sectors: u64,
    warns: Vec<String>,
    fresh: bool,
    bios_part_start: u64,
}

fn build_vbr(spc: u8, fat_sec: u32, total: u32, start: u64) -> [u8; 512] {
    let mut vbr = [0u8; 512];
    vbr[0] = 0xEB; vbr[1] = 0x58; vbr[2] = 0x90;
    vbr[3..11].copy_from_slice(b"AETERNA ");
    w16(&mut vbr, 11, 512); vbr[13] = spc; w16(&mut vbr, 14, 32);
    vbr[16] = 2; w16(&mut vbr, 17, 0); w16(&mut vbr, 19, 0); vbr[21] = 0xF8;
    w16(&mut vbr, 22, 0); w16(&mut vbr, 24, 63); w16(&mut vbr, 26, 255);
    w32(&mut vbr, 28, start as u32); w32(&mut vbr, 32, total);
    w32(&mut vbr, 36, fat_sec); w16(&mut vbr, 40, 0); w16(&mut vbr, 42, 0);
    w32(&mut vbr, 44, 2); w16(&mut vbr, 48, 1); w16(&mut vbr, 50, 6);
    vbr[64] = 0x80; vbr[66] = 0x29; w32(&mut vbr, 67, 0xAE05AE05);
    vbr[71..82].copy_from_slice(b"AETERNA ESP"); vbr[82..90].copy_from_slice(b"FAT32   ");
    vbr[510] = 0x55; vbr[511] = 0xAA;
    vbr
}

fn fat_geometry(total: u32) -> (u8, u32, u32) {
    const RSVD: u32 = 32; const NFAT: u32 = 2;
    let mut s: u32 = 8;
    loop {
        let tmp2 = (256 * s + NFAT) / 2;
        let fsz = (total - RSVD + tmp2 - 1) / tmp2;
        let drel = RSVD + fsz * NFAT;
        if total.saturating_sub(drel) / s >= 65600 || s == 1 { break; }
        s /= 2;
    }
    let tmp2 = (256 * s + NFAT) / 2;
    let fat = (total - RSVD + tmp2 - 1) / tmp2;
    (s as u8, fat, RSVD + fat * NFAT)
}

fn leak(s: String) -> &'static [u8] { alloc::boxed::Box::leak(s.into_boxed_str()).as_bytes() }

fn build_plan(d: &VDisk, g: &Gpt, ed: &Edit, cfg: &Config, img: &Images) -> Result<CPlan, String> {
    if let Some((_, t)) = validate(d, Some(g), ed, img).into_iter().find(|(e, _)| *e) { return Err(t); }
    let esp0 = ed.esp().ok_or_else(|| String::from("no ESP"))?.clone();
    let aet0 = ed.aet().ok_or_else(|| String::from("no AETERNA partition"))?.clone();
    let esp_format = ed.esp_formats();

    // ── new entry array
    let mut ne = if ed.fresh { alloc::vec![0u8; g.entries.len()] } else { g.entries.clone() };
    let mut changed: Vec<usize> = Vec::new();
    for p in &ed.deleted {
        let s = p.slot.unwrap();
        ne[s * g.ent_sz..(s + 1) * g.ent_sz].fill(0);
        changed.push(s);
    }
    let seed: [u8; 16] = { let mut s = [0u8; 16]; s.copy_from_slice(&g.hdr[56..72]); s };
    let mut parts: Vec<EPart> = Vec::new();
    for p in &ed.parts {
        let mut p = p.clone();
        let slot = match p.slot {
            Some(s) => s,
            None => (0..g.n_ent).find(|&i| ne[i * g.ent_sz..i * g.ent_sz + 16].iter().all(|&b| b == 0))
                .ok_or_else(|| String::from("The GPT has no free partition entry."))?,
        };
        if p.slot.is_none() || p.retagged() {
            let e = &mut ne[slot * g.ent_sz..(slot + 1) * g.ent_sz];
            let old_guid: [u8; 16] = { let mut x = [0u8; 16]; x.copy_from_slice(&e[16..32]); x };
            e[0..16].copy_from_slice(&p.type_guid);
            if p.slot.is_none() || old_guid.iter().all(|&b| b == 0) { e[16..32].copy_from_slice(&rand_guid(&seed)); }
            w64(e, 32, p.start); w64(e, 40, p.end); w64(e, 48, 0);
            e[56..].fill(0);
            for (i, c) in p.name.chars().enumerate().take((g.ent_sz - 56) / 2) { w16(e, 56 + i * 2, c as u16); }
            changed.push(slot);
        }
        p.slot = Some(slot);
        parts.push(p);
    }
    let find = |key: u64| -> EPart { parts.iter().find(|p| p.start == key).unwrap().clone() };
    let esp = find(esp0.start);
    let aet = find(aet0.start);

    // ── GPT sectors
    let ecrc = crc32(&ne[..g.n_ent * g.ent_sz]);
    let fix_hdr = |h: &[u8; 512]| -> [u8; 512] {
        let mut x = *h;
        let hs = rd32(&x, 12) as usize;
        w32(&mut x, 88, ecrc); w32(&mut x, 16, 0);
        let c = crc32(&x[..hs]); w32(&mut x, 16, c);
        x
    };
    let ent_secs = (g.n_ent * g.ent_sz + 511) / 512;
    let sec_changed: Vec<usize> = (0..ent_secs).filter(|&i| ed.fresh || ne[i * 512..i * 512 + 512] != g.entries[i * 512..i * 512 + 512]).collect();
    let sb = |i: usize| -> [u8; 512] { let mut b = [0u8; 512]; b.copy_from_slice(&ne[i * 512..i * 512 + 512]); b };
    let mut gpt_writes: Vec<(u64, [u8; 512], &'static str)> = Vec::new();
    for &i in &sec_changed { gpt_writes.push((g.bak_ent_lba + i as u64, sb(i), "GPT backup entry")); }
    gpt_writes.push((g.bak_hdr_lba, fix_hdr(&g.bak_hdr), "GPT backup header"));
    for &i in &sec_changed { gpt_writes.push((g.ent_lba + i as u64, sb(i), "GPT primary entry")); }
    gpt_writes.push((1, fix_hdr(&g.hdr), "GPT primary header"));

    // ── BIOS loader
    let mut bios = None;
    let mut bios_part_start = 0;
    let mut mbr = None;
    if ed.bios_loader {
        let bp = parts.iter().find(|p| p.is_bios()).ok_or_else(|| String::from("no BIOS boot partition"))?;
        let st2 = &img.bios[0x800..];
        bios = Some((bp.start, ((st2.len() + 511) / 512) as u64));
        bios_part_start = bp.start;
    }
    if ed.fresh || ed.bios_loader {
        let mut m = [0u8; 512];
        if !ed.fresh && !disk_read(d.index, 0, 1, &mut m) { return Err(String::from("cannot read the MBR")); }
        if ed.bios_loader {
            m[..446].copy_from_slice(&img.bios[..446]);
            w64(&mut m, 0x40, bios_part_start);
        }
        if ed.fresh {
            m[446..510].fill(0);
            m[446] = 0; m[447] = 0; m[448] = 2; m[449] = 0; m[450] = 0xEE; m[451] = 0xFF; m[452] = 0xFF; m[453] = 0xFF;
            w32(&mut m, 454, 1); w32(&mut m, 458, (d.sectors - 1).min(0xFFFF_FFFF) as u32);
        }
        m[510] = 0x55; m[511] = 0xAA;
        mbr = Some(m);
    }

    // ── ESP
    let mut ov = Ov::new(d.index);
    let mut files: Vec<FileJob> = Vec::new();
    let mut paths: Vec<Vec<&'static [u8; 11]>> = Vec::new();
    let mut zero_fat = None;
    let fat;
    if esp_format {
        let total = esp.sectors() as u32;
        let (spc, fat_sec, data_rel) = fat_geometry(total);
        ov.zero.push((esp.start, esp.end + 1));
        fat = Fat { part_start: esp.start, spc: spc as u32, rsvd: 32, nfats: 2, fatsz: fat_sec, root: 2,
                    data_start: esp.start + data_rel as u64, max_cluster: (total - data_rel) / spc as u32 + 1, fsinfo_lba: Some(esp.start + 1) };
        zero_fat = Some((esp.start + 32, esp.start + 32 + 2 * fat_sec as u64));
        let vbr = build_vbr(spc, fat_sec, total, esp.start);
        *ov.fresh(esp.start, "boot-sector") = vbr;
        *ov.fresh(esp.start + 6, "boot-sector") = vbr;
        let mut fsi = [0u8; 512];
        w32(&mut fsi, 0, 0x4161_5252); w32(&mut fsi, 484, 0x6141_7272); w32(&mut fsi, 488, 0xFFFF_FFFF); w32(&mut fsi, 492, 0xFFFF_FFFF);
        fsi[510] = 0x55; fsi[511] = 0xAA;
        *ov.fresh(esp.start + 1, "FSInfo") = fsi;
        *ov.fresh(esp.start + 7, "FSInfo") = fsi;
        fat.set(&mut ov, 0, 0x0FFF_FFF8)?; fat.set(&mut ov, 1, FAT_EOC)?; fat.set(&mut ov, 2, FAT_EOC)?;
        for s in 0..spc as u64 { ov.fresh(fat.clus_lba(2) + s, "dir-new"); }
        {
            let sec = ov.edit(fat.clus_lba(2), "dir-new")?;
            sec[0..11].copy_from_slice(b"AETERNA ESP"); sec[11] = 0x08;
        }
        let cfg_text = leak(build_cfg(false, &Globals::from_config(cfg), false, ""));
        let efi_c = fat.mkdir(&mut ov, fat.root, true, NAME_EFI, 0)?;
        let efiboot_c = fat.mkdir(&mut ov, efi_c, false, NAME_BOOT, 0)?;
        let boot_c = fat.mkdir(&mut ov, fat.root, true, NAME_BOOT, 0)?;
        let spec: [(&'static str, &'static [u8; 11], &'static [u8], u8, u32, Vec<&'static [u8; 11]>); 3] = [
            ("BOOTX64.EFI", NAME_BX64, img.efi, 0, efiboot_c, alloc::vec![NAME_EFI, NAME_BOOT, NAME_BX64]),
            ("KERNEL", NAME_KRN, img.kernel, 0, boot_c, alloc::vec![NAME_BOOT, NAME_KRN]),
            ("ospab.cfg", NAME_CFG, cfg_text, 0x18, boot_c, alloc::vec![NAME_BOOT, NAME_CFG]),
        ];
        let cb = fat.spc as usize * 512;
        for (shown, name, data, nt, dir, path) in spec {
            if data.is_empty() { return Err(format!("{} is missing from the installer media.", shown)); }
            let clusters = fat.alloc(&mut ov, (data.len() + cb - 1) / cb)?;
            fat.link(&mut ov, &clusters)?;
            fat.dir_add(&mut ov, dir, &mk_entry(name, 0x20, nt, clusters[0], data.len() as u32))?;
            files.push(FileJob { shown, name, data, clusters });
            paths.push(path);
        }
    } else {
        fat = parse_fat(d.index, &esp.to_part())?;
        let (efi_cluster, efi_existed) = match fat.dir_find(&ov, fat.root, NAME_EFI)? {
            Some(h) if h.is_dir => (h.cluster, true),
            Some(_) => return Err(String::from("\\EFI on the ESP is a file, not a directory; refusing.")),
            None => (fat.mkdir(&mut ov, fat.root, true, NAME_EFI, 0)?, false),
        };
        if efi_existed && fat.dir_find(&ov, efi_cluster, NAME_DIR)?.is_some() {
            return Err(String::from("\\EFI\\ospab already exists on the ESP (earlier install?).\nDelete that folder first or format the ESP (F)."));
        }
        let ospab_dir = fat.mkdir(&mut ov, efi_cluster, false, NAME_DIR, 0x08)?;
        let cfg_text = leak(build_cfg(true, &Globals::from_config(cfg), false, ""));
        let spec: [(&'static str, &'static [u8; 11], &'static [u8], u8); 3] = [
            ("OSPABLDR.EFI", NAME_LDR, img.efi, 0), ("ospab.cfg", NAME_CFG, cfg_text, 0x18), ("KERNEL", NAME_KRN, img.kernel, 0),
        ];
        let cb = fat.spc as usize * 512;
        let mut used = 1u32 + if efi_existed { 0 } else { 1 };
        for (shown, name, data, nt) in spec {
            if data.is_empty() { return Err(format!("{} is missing from the installer media.", shown)); }
            let n = (data.len() + cb - 1) / cb;
            let clusters = fat.alloc(&mut ov, n)?;
            fat.link(&mut ov, &clusters)?;
            fat.dir_add(&mut ov, ospab_dir, &mk_entry(name, 0x20, nt, clusters[0], data.len() as u32))?;
            used += n as u32;
            files.push(FileJob { shown, name, data, clusters });
            paths.push(alloc::vec![NAME_EFI, NAME_DIR, name]);
        }
        if let Some(l) = fat.fsinfo_lba {
            let s = ov.read(l)?;
            if rd32(&s, 0) == 0x4161_5252 && rd32(&s, 484) == 0x6141_7272 {
                let m = ov.edit(l, "FSInfo")?;
                let free = rd32(m, 488);
                if free != 0xFFFF_FFFF { w32(m, 488, free.saturating_sub(used)); }
                let last = files.iter().filter_map(|f| f.clusters.last().copied()).max().unwrap_or(2);
                w32(m, 492, last + 1);
            }
        }
    }

    // ── AETERNA identity
    let mut id = [0u8; 512];
    id[0..8].copy_from_slice(b"AETERNA ");
    let ver = crate::version::VERSION_STR.as_bytes();
    id[8..8 + ver.len().min(16)].copy_from_slice(&ver[..ver.len().min(16)]);
    let arch = crate::version::ARCH.as_bytes();
    id[24..24 + arch.len().min(8)].copy_from_slice(&arch[..arch.len().min(8)]);
    let date = crate::version::BUILD_DATE.as_bytes();
    id[32..32 + date.len().min(16)].copy_from_slice(&date[..date.len().min(16)]);
    let host = &cfg.host[..cfg.host_len];
    id[48..48 + host.len().min(32)].copy_from_slice(&host[..host.len().min(32)]);
    let loc = LOCALES[cfg.locale].as_bytes();
    id[80..80 + loc.len().min(16)].copy_from_slice(&loc[..loc.len().min(16)]);
    w64(&mut id, 96, esp.start); w64(&mut id, 104, aet.start); w64(&mut id, 112, aet.sectors() / 2048);
    id[510] = 0xAE; id[511] = 0x05;
    let v2 = (aet.start + ospab_os::fs::disk_sync::ROOT_SKIP + ospab_os::fs::disk_sync::LEGACY_SECTORS + 7) & !7;
    let wipe = (v2, 8u64);
    if v2 + 8 > aet.end { return Err(String::from("The AETERNA partition is too small.")); }

    let tree = provision::base_tree(cfg);
    let store_est = provision::serialize(&tree).len() + opts::pkg_total(cfg, img) + 8192;
    if store_est > provision::MAX_STORE_BYTES {
        return Err(String::from("The selected packages do not fit into the 8 MiB saved layer.\nGo back and deselect some."));
    }

    // ── what may be written
    let mut allowed = alloc::vec![(esp.start, esp.end + 1), (aet.start, aet.end + 1)];
    for (l, _, _) in &gpt_writes { allowed.push((*l, *l + 1)); }
    if mbr.is_some() { allowed.push((0, 1)); }
    if let Some((s, n)) = bios { allowed.push((s, s + n)); }

    let mut total = ov.map.len() as u64 + gpt_writes.len() as u64 + 1 + 1 + 8 + (store_est / 512 + 1) as u64;
    if let Some((a, b)) = zero_fat { total += b - a; }
    if let Some((_, n)) = bios { total += n; }
    for f in &files { total += f.clusters.len() as u64 * fat.spc as u64; }

    let mut warns: Vec<String> = validate(d, Some(g), ed, img).into_iter().filter(|(e, _)| !*e).map(|(_, t)| t).collect();
    if ed.fresh {
        if let Tbl::Blank(fs) = probe_table(d) { if !fs.is_empty() { warns.push(format!("{} ({}) {}", tr("The disk holds a filesystem"), fs, tr("without a partition table; it is destroyed."))); } }
    }
    Ok(CPlan {
        new_starts: ed.parts.iter().filter(|x| x.slot.is_none()).map(|x| x.start).collect(),
        parts, deleted: ed.deleted.clone(), changed_slots: changed, entries: ne, gpt_writes, mbr, esp, esp_format, fat, ov, zero_fat, files, paths,
        aet, identity: id, wipe, bios, tree, store_est, listing: provision::planned_files(cfg),
        pkg_names: img.pkgs.iter().enumerate().filter(|(i, _)| cfg.pkgs.get(*i).copied().unwrap_or(false))
            .map(|(_, p)| String::from(p.file.trim_end_matches(".tmt"))).collect(),
        allowed, total_sectors: total, warns, fresh: ed.fresh, bios_part_start,
    })
}

// ── Editor page ──────────────────────────────────────────────────────────────
enum Row { P(usize), F(usize) }

fn rows_of(ed: &Edit, gp: &[Gap]) -> Vec<Row> {
    let mut v: Vec<(u64, Row)> = Vec::new();
    for (i, p) in ed.parts.iter().enumerate() { v.push((p.start, Row::P(i))); }
    for (i, g) in gp.iter().enumerate() { if g.visible() { v.push((g.a, Row::F(i))); } }
    v.sort_by_key(|(s, _)| *s);
    v.into_iter().map(|(_, r)| r).collect()
}

fn role_of(ed: &Edit, p: &EPart) -> (String, u32) {
    let mut s = String::new();
    let mut c = FG;
    if Some(p.start) == ed.esp_key { s = String::from(if ed.esp_formats() { tr("ESP, format") } else { tr("ESP, keep") }); c = ACCENT; }
    else if Some(p.start) == ed.aet_key { s = String::from(tr("AETERNA")); c = FG_OK; }
    else if p.is_bios() { s = String::from(if ed.bios_loader { tr("BIOS loader") } else { tr("BIOS boot") }); c = FG_WARN; }
    (s, c)
}

fn kind_color(p: &EPart) -> u32 {
    if p.is_esp() { ESP_COL } else if p.is_aet() { ROOT_COL } else if p.is_bios() { FG_WARN } else { 0x008A6FD0 }
}

fn draw_editor(d: &VDisk, g: &Gpt, ed: &Edit, img: &Images, sel: usize, top: &mut usize, msg: &[(bool, String)], list_rows: usize, bar_row: u64, msg_row: u64) -> usize {
    let gp = gaps(ed, g);
    let rs = rows_of(ed, &gp);
    let sel = sel.min(rs.len().saturating_sub(1));
    if sel < *top { *top = sel; }
    if sel >= *top + list_rows { *top = sel + 1 - list_rows; }
    for i in 0..list_rows {
        let r = R_BODY + 2 + i as u64;
        clear_panel_row(r);
        let Some(row) = rs.get(*top + i) else { continue };
        let on = *top + i == sel;
        let bg = if on { SEL_BG } else { BG };
        let mut p = Pen::at(0, r).on(bg);
        p.put(if on { "\u{25B6} " } else { "  " }, ACCENT);
        match row {
            Row::P(k) => {
                let e = &ed.parts[*k];
                let (role, rc) = role_of(ed, e);
                let num = match e.slot { Some(s) if !e.retagged() || true => format!("{}", s + 1), _ => String::from("+") };
                p.put(&num, if e.slot.is_none() { FG_OK } else { FG_DIM }).pad(6)
                    .put(&truncate(type_name(&e.type_guid), 20), if on { FG_TITLE } else { FG }).pad(28)
                    .put(&truncate(if e.name.is_empty() { "-" } else { e.name.as_str() }, 10), FG).pad(40)
                    .put(&fmt_secs(e.sectors()), FG).pad(50)
                    .put(&format!("{}", e.start), FG_DIM).pad(62).put(&role, rc);
            }
            Row::F(k) => {
                let gap = &gp[*k];
                p.put("-", FG_DIM).pad(6).put(tr("free space"), FG_OK).pad(40)
                    .put(&fmt_secs(gap.b - gap.a), FG_OK).pad(50).put(&format!("{}", gap.a), FG_DIM);
            }
        }
        p.pad(width());
    }
    if *top > 0 { t(width() - 3, R_BODY + 2, "\u{25B2}", ACCENT); }
    if *top + list_rows < rs.len() { t(width() - 3, R_BODY + 1 + list_rows as u64, "\u{25BC}", ACCENT); }

    // bar
    clear_panel_row(bar_row); clear_panel_row(bar_row + 1); clear_panel_row(bar_row + 2);
    Pen::at(2, bar_row).put(tr("Disk layout"), FG_TITLE).put("   /dev/", FG_DIM).put(d.name(), FG).put("  ", FG).put(&fmt_size(d.size_mb), FG_DIM);
    let bw = width() - 4;
    let x0 = (left() + 2) * CW;
    let y = (bar_row + 1) * CH;
    let total = d.sectors.max(1);
    framebuffer::fill_rect(x0, y, bw * CW, CH, BG);
    framebuffer::fill_rect(x0, y + 2, bw * CW, CH - 4, TRACK);
    let selp = match rs.get(sel) { Some(Row::P(k)) => Some(*k), _ => None };
    for (i, e) in ed.parts.iter().enumerate() {
        let px = bw * CW * e.start / total;
        let pw = (bw * CW * e.sectors() / total).max(3);
        framebuffer::fill_rect(x0 + px, y + 2, pw.saturating_sub(1), CH - 4, kind_color(e));
        if Some(i) == selp { framebuffer::fill_rect(x0 + px, y + CH - 2, pw, 2, FG_TITLE); }
    }
    Pen::at(2, bar_row + 2).put("\u{2588}", ESP_COL).put(" EFI   ", FG).put("\u{2588}", ROOT_COL).put(" AETERNA   ", FG)
        .put("\u{2588}", FG_WARN).put(" BIOS boot   ", FG).put("\u{2588}", 0x008A6FD0).put(" other   ", FG).put("\u{2588}", TRACK).put(" free", FG);

    // messages
    let mr_end = rows() - 2;
    for r in msg_row..=mr_end { clear_panel_row(r); }
    let mut r = msg_row;
    for (err, text) in msg {
        if r > mr_end { break; }
        for line in text.lines() {
            if r > mr_end { break; }
            let (mark, col) = if *err { ("\u{2717} ", FG_ERR) } else { ("! ", FG_WARN) };
            Pen::at(2, r).put(mark, col).raw(&truncate(line, (width() as usize).saturating_sub(6)), if *err { FG_ERR } else { FG });
            r += 1;
        }
    }
    sel
}

fn confirm_box(row: u64, title: &str, lines: &[String], border: u32) -> bool {
    let h = lines.len() as u64 + 3;
    draw_box(row, h, border, ERR_BG, tr(title));
    for (i, l) in lines.iter().enumerate() { Pen::at(3, row + 1 + i as u64).on(ERR_BG).raw(&truncate(l, (width() as usize).saturating_sub(5)), FG); }
    Pen::at(3, row + h - 2).on(ERR_BG).put(tr("Press Y to confirm, any other key cancels."), FG_TITLE);
    drain_keys();
    matches!(key(), 'y' | 'Y')
}

fn size_char(c: char) -> bool { c.is_ascii_alphanumeric() || c == '.' }

/// Type + size dialog. Returns an error text, or None (cancelled or done).
fn dialog_new(ed: &mut Edit, g: &Gpt, gap: &Gap, row: u64) -> Option<String> {
    let mut kind = KIND_AET;
    let h = 7;
    for r in row..row + h { clear_panel_row(r); }
    draw_box(row, h, ACCENT, FIELD_BG, tr("New partition"));
    let gap_txt = format!("{}  LBA {}..{}", fmt_secs(gap.b - gap.a), gap.a, gap.b - 1);
    Pen::at(3, row + 1).on(FIELD_BG).put(tr("Free space:"), FG_DIM).put(" ", FG).raw(&gap_txt, FG);
    loop {
        Pen::at(3, row + 2).on(FIELD_BG).put(tr("Type:"), FG_DIM).put(" \u{25C0} ", ACCENT).put(KINDS[kind], FG_TITLE).put(" \u{25B6}", ACCENT).pad(60);
        Pen::at(3, row + 3).on(FIELD_BG).put(tr("\u{2190}\u{2192} change type, Enter accepts, Esc cancels"), FG_DIM).pad(70);
        match key() {
            keyboard::KEY_LEFT | keyboard::KEY_UP => kind = (kind + KINDS.len() - 1) % KINDS.len(),
            keyboard::KEY_RIGHT | keyboard::KEY_DOWN | '\t' => kind = (kind + 1) % KINDS.len(),
            '\n' => break,
            ESC | CTRL_C => return None,
            _ => {}
        }
    }
    let mut size = None;
    if kind != KIND_BIOS {
        let mut buf = [0u8; 32]; let mut len = 0usize;
        loop {
            Pen::at(3, row + 3).on(FIELD_BG).put(tr("Size (512M, 2G, 1.5G or all):"), FG).pad(70);
            if !edit_field(3 + clen(tr("Size (512M, 2G, 1.5G or all):")) + 1, row + 3, 20, &mut buf, &mut len, false, size_char) { return None; }
            match parse_size(core::str::from_utf8(&buf[..len]).unwrap_or("")) {
                Some(s) => { size = s; break; }
                None => { Pen::at(3, row + 4).on(FIELD_BG).put(tr("Cannot read the size."), FG_ERR).pad(70); }
            }
        }
    }
    match add_part(ed, g, gap, kind, size) { Ok(()) => None, Err(e) => Some(e) }
}

fn editor(d: &VDisk, ed: &mut Edit, g: &mut Option<Gpt>, tbl_note: &str, img: &Images) -> Nav {
    slog("[CUSTOM] page: editor\r\n");
    let mut sel = 0usize; let mut top = 0usize;
    let mut note: Option<(bool, String)> = None;
    let list_rows = (rows().saturating_sub(R_BODY + 2 + 12)).clamp(3, 12) as usize;
    let bar_row = R_BODY + 3 + list_rows as u64;
    let msg_row = bar_row + 4;
    chrome(2, tr("Partition editor"), FG_TITLE,
           &format!("/dev/{}  \u{00B7}  {}  \u{00B7}  {}  \u{00B7}  {}", d.name(), fmt_size(d.size_mb), tr(tbl_note), tr("nothing is written on this page")),
           &[("\u{2191}\u{2193}", "Sel"), ("N", "New"), ("D", "Del"), ("E", "ESP"), ("A", "AETERNA"), ("F", "Format"), ("B", "BIOS"), ("G", "GPT"), ("U", "Undo"), ("Enter", "Review"), ("Esc", "Back")]);
    Pen::at(2, R_BODY).put("#", FG_DIM).pad(6).put("TYPE", FG_DIM).pad(28).put("NAME", FG_DIM).pad(40).put("SIZE", FG_DIM).pad(50).put("FIRST LBA", FG_DIM).pad(62).put("ROLE", FG_DIM);
    hrule(R_BODY + 1);
    loop {
        let msgs: Vec<(bool, String)> = match g.as_ref() {
            Some(gg) => { let mut m: Vec<(bool, String)> = Vec::new(); if let Some(n) = &note { m.push(n.clone()); } m.extend(validate(d, Some(gg), ed, img)); m }
            None => validate(d, None, ed, img),
        };
        let gg_empty = Gpt { first_usable: 0, last_usable: 0, n_ent: 0, ent_sz: 0, ent_lba: 0, bak_ent_lba: 0, bak_hdr_lba: 0, hdr: [0; 512], bak_hdr: [0; 512], entries: Vec::new(), parts: Vec::new() };
        let gref: &Gpt = g.as_ref().unwrap_or(&gg_empty);
        sel = draw_editor(d, gref, ed, img, sel, &mut top, &msgs, list_rows, bar_row, msg_row);
        let gp = gaps(ed, gref);
        let rs = rows_of(ed, &gp);
        let cur = rs.get(sel);
        note = None;
        let k = key();
        match k {
            keyboard::KEY_UP => { if !rs.is_empty() { sel = if sel == 0 { rs.len() - 1 } else { sel - 1 }; } }
            keyboard::KEY_DOWN => { if !rs.is_empty() { sel = (sel + 1) % rs.len(); } }
            ESC => return Nav::Back,
            CTRL_C | 'q' | 'Q' => return Nav::Quit,
            'g' | 'G' => {
                if g.is_none() { *g = Some(fresh_gpt(d)); ed.fresh = true; ed.parts.clear(); sel = 0; }
                else { note = Some((true, String::from(tr("A partition table already exists.")))); }
            }
            _ if g.is_none() => {}
            'u' | 'U' => {
                let keep_fresh = ed.fresh;
                *ed = if keep_fresh { Edit { parts: Vec::new(), deleted: Vec::new(), fresh: true, esp_key: None, esp_format: false, aet_key: None, bios_loader: false } }
                      else { Edit::new(d, gref, false) };
                note = Some((false, String::from(tr("All edits were undone."))));
            }
            'n' | 'N' => match cur {
                Some(Row::F(i)) => {
                    let gap = gp[*i];
                    let r = dialog_new(ed, gref, &gap, msg_row);
                    if let Some(e) = r { note = Some((true, e)); }
                }
                _ => note = Some((true, String::from(tr("Select a free space row to create a partition.")))),
            },
            'd' | 'D' | keyboard::KEY_DELETE => match cur {
                Some(Row::P(i)) => {
                    let i = *i;
                    let e = ed.parts[i].clone();
                    let fs = probe_fs(d.index, e.start);
                    let mut lines = alloc::vec![format!("#{}  {}  {}  LBA {}..{}", e.slot.map_or(0, |s| s + 1), type_name(&e.type_guid), fmt_secs(e.sectors()), e.start, e.end)];
                    if e.slot.is_some() {
                        lines.push(format!("{}: {}", tr("Contains"), if fs.is_empty() { tr("unknown or empty") } else { fs }));
                        if is_other_os(fs, &e.type_guid) { lines.push(String::from(tr("It looks like another operating system. It will not start any more."))); }
                        if e.is_esp() { lines.push(String::from(tr("This is an EFI System Partition: systems that boot from it will not start."))); }
                        lines.push(String::from(tr("Only the table entry is removed; the data stays until it is overwritten.")));
                    }
                    if confirm_box(msg_row, "Delete this partition?", &lines, FG_ERR) { delete_part(ed, i); }
                    for r in msg_row..rows() - 1 { clear_panel_row(r); }
                }
                _ => note = Some((true, String::from(tr("Select a partition to delete.")))),
            },
            'e' | 'E' => match cur {
                Some(Row::P(i)) => {
                    let e = ed.parts[*i].clone();
                    if !e.is_esp() { note = Some((true, String::from(tr("Only an EFI System partition can be the ESP.")))); }
                    else if ed.esp_key == Some(e.start) { ed.esp_key = None; }
                    else { ed.esp_key = Some(e.start); ed.esp_format = e.slot.is_none() || parse_fat(d.index, &e.to_part()).is_err(); }
                }
                _ => note = Some((true, String::from(tr("Select a partition.")))),
            },
            'f' | 'F' => match cur {
                Some(Row::P(i)) => {
                    let e = ed.parts[*i].clone();
                    if !e.is_esp() { note = Some((true, String::from(tr("Only the ESP is formatted by the installer.")))); }
                    else {
                        if ed.esp_key != Some(e.start) { ed.esp_key = Some(e.start); ed.esp_format = e.slot.is_none() || parse_fat(d.index, &e.to_part()).is_err(); }
                        if e.slot.is_none() { note = Some((false, String::from(tr("A new ESP is always formatted.")))); }
                        else { ed.esp_format = !ed.esp_format; }
                    }
                }
                _ => note = Some((true, String::from(tr("Select the ESP partition.")))),
            },
            'a' | 'A' => match cur {
                Some(Row::P(i)) => {
                    let i = *i;
                    let e = ed.parts[i].clone();
                    if e.is_esp() || e.is_bios() { note = Some((true, String::from(tr("This partition type cannot hold AETERNA.")))); }
                    else if ed.aet_key == Some(e.start) {
                        ed.aet_key = None;
                        let p = &mut ed.parts[i];
                        if p.slot.is_some() { p.type_guid = p.orig_type; p.name = p.orig_name.clone(); }
                    } else {
                        if let Some(old) = ed.aet_key {
                            if let Some(op) = ed.parts.iter_mut().find(|p| p.start == old) { if op.slot.is_some() { op.type_guid = op.orig_type; op.name = op.orig_name.clone(); } }
                        }
                        let p = &mut ed.parts[i];
                        p.type_guid = LINUX_GUID; p.name = String::from(AET_NAME);
                        if p.slot.is_none() { p.orig_type = LINUX_GUID; p.orig_name = String::from(AET_NAME); }
                        ed.aet_key = Some(e.start);
                    }
                }
                _ => note = Some((true, String::from(tr("Select a partition.")))),
            },
            'b' | 'B' => {
                if ed.bios_loader { ed.bios_loader = false; }
                else if img.bios.is_empty() { note = Some((true, String::from(tr("This medium has no BIOS loader.")))); }
                else {
                    if !ed.parts.iter().any(|p| p.is_bios()) {
                        let spot = gp.iter().find_map(|gp1| bios_spot(gp1).map(|_| *gp1));
                        match spot {
                            Some(gap) => { if let Err(e) = add_part(ed, gref, &gap, KIND_BIOS, None) { note = Some((true, e)); } }
                            None => note = Some((true, String::from(tr("No free space for a BIOS boot partition (1 MiB).")))),
                        }
                    }
                    if ed.parts.iter().any(|p| p.is_bios()) {
                        ed.bios_loader = true;
                        if !ed.esp_formats() { if let Some(e) = ed.esp().cloned() { if e.slot.is_some() { ed.esp_format = true; } } }
                    }
                }
            }
            '\n' => {
                let errs: Vec<(bool, String)> = validate(d, Some(gref), ed, img).into_iter().filter(|(e, _)| *e).collect();
                if errs.is_empty() { return Nav::Next; }
                note = Some((true, String::from(tr("Fix the problems marked with a cross first."))));
            }
            _ => {}
        }
    }
}

// ── Review page ──────────────────────────────────────────────────────────────
fn plan_lines(d: &VDisk, g: &Gpt, p: &CPlan, cfg: &Config, img: &Images) -> Vec<(String, String, u32)> {
    let mut v: Vec<(String, String, u32)> = Vec::new();
    let k = |s: &str| String::from(tr(s));
    let model = if d.model.is_empty() { d.bus } else { d.model };
    v.push((k("Target disk"), format!("/dev/{}   {}   {}", d.name(), fmt_size(d.size_mb), truncate(model, 30)), FG_TITLE));
    for w in &p.warns { v.push((k("Warning"), w.clone(), FG_WARN)); }
    let mut n = 1;
    let mut step = |s: &mut Vec<(String, String, u32)>, text: String, fg: u32| { s.push((format!("{} {}", tr("Operation"), n), text, fg)); n += 1; };
    if p.esp_format {
        let (a, b) = p.zero_fat.unwrap();
        step(&mut v, format!("{} ESP #{}  FAT32  LBA {}..{}", tr("Format"), p.esp.slot.unwrap() + 1, p.esp.start, p.esp.end), FG_WARN);
        v.push((String::new(), format!("FAT1/FAT2 LBA {}..{} (zeroed)", a, b - 1), FG_DIM));
    } else {
        step(&mut v, format!("{} ESP #{}  LBA {}..{}: \\EFI\\ospab", tr("Keep"), p.esp.slot.unwrap() + 1, p.esp.start, p.esp.end), FG);
    }
    let meta: Vec<u64> = p.ov.map.keys().copied().collect();
    v.push((String::new(), format!("{}: {}", tr("metadata sectors"), ranges(&meta, 5)), FG_DIM));
    for f in &p.files {
        let mut l: Vec<u64> = Vec::new();
        for &c in &f.clusters { for s in 0..p.fat.spc as u64 { l.push(p.fat.clus_lba(c) + s); } }
        step(&mut v, format!("{} {}  {}  LBA {}", tr("Write"), f.shown, fmt_bytes(f.data.len() as u64), ranges(&l, 2)), FG);
    }
    step(&mut v, format!("{} #{}  LBA {}..{}  ({})", tr("AETERNA partition"), p.aet.slot.unwrap() + 1, p.aet.start, p.aet.end, fmt_secs(p.aet.sectors())), FG);
    v.push((String::new(), format!("LBA {} {}, {}.. {} (~{}), LBA {}..{} {}", p.aet.start, tr("identity"), p.aet.start + 8, tr("saved layer"), fmt_bytes(p.store_est as u64), p.wipe.0, p.wipe.0 + p.wipe.1 - 1, tr("cleared")), FG_DIM));
    for (path, what) in provision::planned_files(cfg).into_iter().take(3) { v.push((String::new(), format!("{}  {}", path, tr(what)), FG_DIM)); }
    if let Some((s, nn)) = p.bios {
        step(&mut v, format!("{} LBA {}..{}  + MBR code (sector 0, bytes 0..445)", tr("BIOS loader stage 2"), s, s + nn - 1), FG_WARN);
    }
    for dp in &p.deleted {
        step(&mut v, format!("{} #{}  {}  LBA {}..{}", tr("Delete partition entry"), dp.slot.unwrap() + 1, type_name(&dp.orig_type), dp.start, dp.end), FG_ERR);
    }
    for pp in &p.parts {
        let s = pp.slot.unwrap();
        if !p.changed_slots.contains(&s) { continue; }
        let what = if p.new_starts.contains(&pp.start) { tr("Create partition") } else { tr("Retype partition") };
        step(&mut v, format!("{} #{}  {}  {}  LBA {}..{}  ({})", what, s + 1, type_name(&pp.type_guid), pp.name, pp.start, pp.end, fmt_secs(pp.sectors())), FG_OK);
    }
    let _ = g;
    let mut gl: Vec<u64> = p.gpt_writes.iter().map(|(l, _, _)| *l).collect();
    gl.sort();
    step(&mut v, format!("{}{}: LBA {}", if p.fresh { tr("New GPT") } else { tr("GPT") }, if p.fresh { " + protective MBR" } else { "" }, ranges(&gl, 4)), FG);
    if p.mbr.is_some() { v.push((String::new(), String::from("MBR LBA 0"), FG_DIM)); }
    let others: Vec<String> = p.parts.iter().filter(|x| !p.changed_slots.contains(&x.slot.unwrap()) && x.start != p.esp.start).map(|x| format!("#{}", x.slot.unwrap() + 1)).collect();
    v.push((k("Untouched"), format!("{} {}", tr("partitions"), if others.is_empty() { String::from("-") } else { others.join(" ") }), FG_OK));
    v.extend(settings_lines(cfg, img));
    v.push((k("Total"), format!("{} {} ({})", p.total_sectors, tr("sectors will be written"), fmt_bytes(p.total_sectors * 512)), FG_TITLE));
    v
}

fn page_review(d: &VDisk, g: &Gpt, p: &CPlan, cfg: &Config, img: &Images) -> Nav {
    slog("[CUSTOM] page: review\r\n");
    chrome(3, tr("Review and confirm"), FG_TITLE, tr("Every write in order, with sectors. Nothing has been written yet."),
           &[("\u{2191}\u{2193}", tr("Scroll")), ("Enter", tr("Install")), ("Esc", tr("Back"))]);
    let lines = plan_lines(d, g, p, cfg, img);
    slog("[CUSTOM] === plan ===\r\n");
    for (a, b, _) in &lines { slog("[CUSTOM] "); slog(a); slog(": "); slog(b); slog("\r\n"); }
    let br = rows().saturating_sub(7);
    let view = (br - 1 - R_BODY) as usize;
    let mut top = 0usize;
    draw_box(br, 3, FG_ERR, ERR_BG, tr("WARNING"));
    Pen::at(3, br + 1).on(ERR_BG).put(tr("The partition table of this disk is changed as listed above."), FG);
    let pr = br + 4;
    Pen::at(2, pr).put(tr("Type "), FG).raw("yes", FG_TITLE).put(tr(" and press Enter to install:"), FG);
    drain_keys();
    let mut buf = [0u8; 8]; let mut len = 0usize; let mut msg = false;
    let fc = 4 + clen(tr("Type ")) + 3 + clen(tr(" and press Enter to install:"));
    loop {
        draw_lines(&lines, top, R_BODY, R_BODY + view as u64);
        let mut pn = Pen::at(fc, pr).on(FIELD_BG);
        pn.put(" ", FG);
        for i in 0..len { cell(pn.col, pr, buf[i] as char, FG_TITLE, FIELD_BG); pn.col += 1; }
        pn.put("_", ACCENT).pad(fc + 10);
        clear_panel_row(pr + 1);
        if msg { t(2, pr + 1, tr("Type yes to continue, or press Esc to go back."), FG_ERR); }
        match key() {
            keyboard::KEY_UP => top = top.saturating_sub(1),
            keyboard::KEY_DOWN => { if top + view < lines.len() { top += 1; } }
            keyboard::KEY_PGUP => top = top.saturating_sub(view),
            keyboard::KEY_PGDN => top = (top + view).min(lines.len().saturating_sub(view)),
            '\n' => {
                if buf[..len].eq_ignore_ascii_case(b"yes") { slog("[CUSTOM] confirmed\r\n"); return Nav::Next; }
                msg = true;
            }
            ESC => return Nav::Back,
            CTRL_C => return Nav::Quit,
            BKSP => { if len > 0 { len -= 1; } }
            c if c.is_ascii_alphabetic() && len < 6 => { buf[len] = c as u8; len += 1; msg = false; }
            _ => {}
        }
    }
}

// ── Entry ────────────────────────────────────────────────────────────────────
pub fn run(d: &VDisk, cfg: &Config, img: &Images) -> Nav {
    set_custom(true);
    let r = run_inner(d, cfg, img);
    set_custom(false);
    r
}

fn wait_back(row: u64) -> Nav {
    let _ = row;
    footer(&[("Esc", "Back")], "");
    drain_keys();
    loop {
        match key() {
            ESC | '\n' => return Nav::Back,
            CTRL_C | 'q' | 'Q' => return Nav::Quit,
            _ => {}
        }
    }
}

fn run_inner(d: &VDisk, cfg: &Config, img: &Images) -> Nav {
    slog("[CUSTOM] scanning /dev/"); slog(d.name()); slog("\r\n");
    let tbl = probe_table(d);
    let (mut g, note, mut ed): (Option<Gpt>, &str, Edit) = match tbl {
        Tbl::Gpt(g) => { let e = Edit::new(d, &g, false); (Some(g), "GPT", e) }
        Tbl::Blank(_) => (None, "no partition table",
            Edit { parts: Vec::new(), deleted: Vec::new(), fresh: false, esp_key: None, esp_format: false, aet_key: None, bios_loader: false }),
        Tbl::Mbr(lines) => {
            chrome(2, tr("Partition editor"), FG_TITLE, tr("This disk has an MBR partition table (read only)."), &[("Esc", "Back")]);
            Pen::at(2, R_BODY).put("#", FG_DIM).pad(6).put("MBR", FG_DIM);
            hrule(R_BODY + 1);
            for (i, l) in lines.iter().enumerate() { Pen::at(2, R_BODY + 2 + i as u64).raw(l, FG); }
            error_box(R_BODY + 8, tr("MBR disk"), tr("The editor works on GPT disks only. It does not convert or change an MBR table.\nUse \"Erase entire disk\" (the whole disk is replaced) or convert the disk\nto GPT with gdisk from another system. The disk was not touched."));
            return wait_back(0);
        }
        Tbl::Bad(msg) => {
            chrome(2, tr("Partition editor"), FG_TITLE, tr("The partition table of this disk cannot be used."), &[("Esc", "Back")]);
            error_box(R_BODY, tr("Cannot edit this disk"), &msg);
            return wait_back(0);
        }
    };
    loop {
        match editor(d, &mut ed, &mut g, note, img) {
            Nav::Back => return Nav::Back,
            Nav::Quit => return Nav::Quit,
            Nav::Next => {}
        }
        let gref = g.as_ref().unwrap();
        let plan = match build_plan(d, gref, &ed, cfg, img) {
            Ok(p) => p,
            Err(e) => {
                slog("[CUSTOM] plan failed: "); slog(&e); slog("\r\n");
                chrome(2, tr("Partition editor"), FG_TITLE, tr("The plan cannot be built."), &[("Esc", "Back")]);
                error_box(R_BODY, tr("Plan failed"), &e);
                if let Nav::Quit = wait_back(0) { return Nav::Quit; }
                continue;
            }
        };
        match page_review(d, gref, &plan, cfg, img) {
            Nav::Back => continue,
            Nav::Quit => return Nav::Quit,
            Nav::Next => {}
        }
        execute(d, gref, plan, &ed, cfg, img);
        return Nav::Next;
    }
}

// ── Execution ────────────────────────────────────────────────────────────────
fn execute(d: &VDisk, g: &Gpt, mut plan: CPlan, ed: &Edit, cfg: &Config, img: &Images) {
    chrome(4, tr("Installing AETERNA"), FG_TITLE,
           &format!("{} /dev/{} \u{2014} {}", tr("Writing to"), d.name(), tr("do not power off or remove the disk.")), &[]);
    footer(&[], "Installing\u{2026} please wait");
    for i in 0..labels().len() { step_draw(i, St::Pending, ""); }
    t(2, R_OVR, tr("Overall progress"), FG_DIM);
    WRITE_ERRS.store(0, Ordering::Relaxed);
    P_TOTAL.store(0, Ordering::Relaxed);
    S_TOTAL.store(0, Ordering::Relaxed);
    draw_overall(0);
    let mut w = Writer { disk: d.index, allowed: &plan.allowed, total: plan.total_sectors, done: 0, last_pm: u64::MAX, errors: 0 };
    macro_rules! die { ($i:expr, $msg:expr) => {{ install_failed($i, $msg); return; }} }

    // 0 — the disk must still look as it did in the editor
    step_begin(0, 0);
    if ed.fresh {
        match probe_table(d) { Tbl::Blank(_) => {} _ => die!(0, "the disk changed since the review; nothing was written") }
    } else {
        match parse_gpt(d) {
            Ok(g2) if g2.entries == g.entries && g2.hdr == g.hdr && g2.bak_hdr == g.bak_hdr => {}
            _ => die!(0, "the partition table changed since the review; nothing was written"),
        }
    }
    step_end(0, St::Ok, "unchanged since review");

    // 1 — format: zero the FAT area
    step_begin(1, 0);
    if let Some((a, b)) = plan.zero_fat {
        let zero = alloc::vec![0u8; BATCH * 512];
        let mut l = a;
        while l < b {
            let n = (b - l).min(BATCH as u64);
            if !w.write(l, &zero[..n as usize * 512]) { die!(1, "write error while formatting the ESP"); }
            l += n;
        }
        disk_flush(d.index);
        step_end(1, St::Ok, &format!("FAT32, {} B clusters", plan.fat.spc * 512));
    } else {
        step_end(1, St::Ok, "kept as it is");
    }

    // 2 — file data, then FAT / boot sectors / directories (links last)
    step_begin(2, 0);
    for f in &plan.files {
        if !write_file(&mut w, &plan.fat, f) { die!(2, "write error while copying files"); }
    }
    disk_flush(d.index);
    let mut order: Vec<(u8, u64)> = plan.ov.map.iter().map(|(l, (_, lab))| {
        let rank = match *lab { "FAT" => 0, "boot-sector" | "FSInfo" => 1, "dir-new" => 2, _ => 3 };
        (rank, *l)
    }).collect();
    order.sort();
    let mut i = 0usize;
    let mut flushed_fat = false;
    while i < order.len() {
        let (rank, lba) = order[i];
        if rank >= 2 && !flushed_fat { disk_flush(d.index); flushed_fat = true; }
        let mut j = i + 1;
        while j < order.len() && order[j].0 == rank && order[j].1 == order[j - 1].1 + 1 && (j - i) < BATCH { j += 1; }
        let mut buf = Vec::with_capacity((j - i) * 512);
        for k in i..j { buf.extend_from_slice(&plan.ov.map[&order[k].1].0); }
        if !w.write(lba, &buf) { die!(2, "write error while updating the ESP metadata"); }
        i = j;
    }
    disk_flush(d.index);
    step_end(2, St::Ok, &format!("{} files", plan.files.len()));

    // 3 — AETERNA partition
    step_begin(3, 0);
    let aet_start = plan.aet.start;
    if !w.write(aet_start, &plan.identity) { die!(3, "cannot write the identity record"); }
    if !w.write(plan.wipe.0, &[0u8; 8 * 512]) { die!(3, "cannot clear the volume area"); }
    ospab_os::fs::disk_sync::set_read_only(true);
    let (pk_done, pk_bad) = provision::add_packages(cfg, img, &mut plan.tree);
    for p in &pk_bad { slog("[CUSTOM] package problem: "); slog(p); slog("\r\n"); }
    let mut store_img = provision::serialize(&plan.tree);
    if store_img.len() > provision::MAX_STORE_BYTES { die!(3, "the packages do not fit into the 8 MiB saved layer"); }
    let store_lba = aet_start + provision::STORE_OFFSET;
    if !provision::write_store(store_lba, &store_img, &mut |l, dd| w.write(l, dd)) { die!(3, "cannot write the saved layer"); }
    disk_flush(d.index);
    step_end(3, St::Ok, &format!("identity + {} files, {} package(s)", plan.tree.len(), pk_done.len()));

    // 4 — BIOS stage 2
    step_begin(4, 0);
    if let Some((s, n)) = plan.bios {
        let st2 = &img.bios[0x800..];
        for k in 0..n {
            let mut sec = [0u8; 512];
            let from = k as usize * 512;
            let m = (st2.len() - from).min(512);
            sec[..m].copy_from_slice(&st2[from..from + m]);
            if !w.write(s + k, &sec) { die!(4, "cannot write the BIOS loader (BIOS boot partition)"); }
        }
        disk_flush(d.index);
        step_end(4, St::Ok, &format!("LBA {}", s));
    } else {
        step_end(4, St::Ok, "not requested");
    }

    // 5 — GPT (backup first), MBR last
    step_begin(5, 0);
    for (lba, data, label) in &plan.gpt_writes {
        slog("[CUSTOM] writing "); slog(label); slog(" at LBA "); slog_dec(*lba); slog("\r\n");
        if !w.write(*lba, data) { die!(5, "cannot update the GPT (partition table may be unchanged)"); }
    }
    disk_flush(d.index);
    if let Some(m) = &plan.mbr {
        if !w.write(0, m) { die!(5, "cannot write the MBR"); }
        disk_flush(d.index);
    }
    step_end(5, St::Ok, "primary + backup");
    P_TOTAL.store(0, Ordering::Relaxed);
    draw_overall(1000);

    // 6 — read back
    step_begin(6, 0);
    let mut checks = verify(d, g, &plan, ed, img);
    checks.push(Check { label: "Saved layer (account)", ok: provision::verify_store(d.index, store_lba, &plan.tree) });
    {
        let mut text = install_log_text();
        text.push_str(&format!("[CUSTOM] result: {} checks so far, {} failed\n", checks.len(), checks.iter().filter(|c| !c.ok).count()));
        plan.tree.insert(String::from("/var/log/install.log"), ospab_os::fs::ramfs::RamNode::File(text.into_bytes()));
        store_img = provision::serialize(&plan.tree);
        let ok = store_img.len() <= provision::MAX_STORE_BYTES
            && provision::write_store(store_lba, &store_img, &mut |l, dd| w.write(l, dd))
            && { disk_flush(d.index); provision::verify_store(d.index, store_lba, &plan.tree) };
        checks.push(Check { label: "Install log saved", ok });
    }
    let failed = checks.iter().filter(|c| !c.ok).count();
    let ok = failed == 0;
    if ok { step_end(6, St::Ok, &format!("{} checks passed", checks.len())); }
    else { step_end(6, St::Fail, &format!("{} of {} checks failed", failed, checks.len())); }
    slog(if ok { "[CUSTOM] install complete, all checks OK\r\n" } else { "[CUSTOM] install complete WITH ERRORS\r\n" });
    draw_checks(R_CHECKS, &checks);
    Pen::at(2, R_CHECKS + 1 + ((checks.len() + 1) / 2) as u64, ).put("Press Enter to continue.", FG);
    footer(&[("Enter", "Continue")], "");
    drain_keys();
    loop { if key() == '\n' { break; } }
    page_done(d, &plan, cfg, &checks, ok);
}

fn verify(d: &VDisk, g: &Gpt, p: &CPlan, ed: &Edit, img: &Images) -> Vec<Check> {
    slog("[CUSTOM] === verification ===\r\n");
    let mut checks: Vec<Check> = Vec::new();
    let mut push = |label: &'static str, ok: bool| {
        slog("[VERIFY] "); slog(label); slog(if ok { ": ok\r\n" } else { ": FAILED\r\n" });
        checks.push(Check { label, ok });
    };
    let g2 = parse_gpt(d);
    push("GPT valid (primary + backup CRC)", g2.is_ok());
    let (same, ents) = match &g2 {
        Ok(n) => {
            let ssz = g.ent_sz;
            let mut same = true;
            if !ed.fresh {
                for i in 0..g.n_ent {
                    if p.changed_slots.contains(&i) { continue; }
                    if n.entries[i * ssz..(i + 1) * ssz] != g.entries[i * ssz..(i + 1) * ssz] { same = false; break; }
                }
            }
            let ents = p.parts.iter().all(|x| n.parts.iter().any(|y| Some(y.slot) == x.slot && y.start == x.start && y.end == x.end && y.type_guid == x.type_guid && y.name == x.name))
                && n.parts.len() == p.parts.len();
            (same, ents)
        }
        Err(_) => (false, false),
    };
    push("Existing partition entries unchanged", same);
    push("Planned partition entries", ents);
    let mut meta_ok = true;
    for (lba, (data, _)) in p.ov.map.iter() {
        let mut b = [0u8; 512];
        if !disk_read(d.index, *lba, 1, &mut b) || &b != data { meta_ok = false; slog("[VERIFY] mismatch at LBA "); slog_dec(*lba); slog("\r\n"); }
    }
    push("ESP metadata read back", meta_ok);
    let rd = Ov::new(d.index);
    for (f, path) in p.files.iter().zip(p.paths.iter()) {
        let hit = p.fat.lookup(&rd, path).ok().flatten();
        let ok = hit.map_or(false, |h| !h.is_dir && p.fat.compare_file(&rd, &h, f.data));
        push(match (p.esp_format, f.shown) {
            (true, "BOOTX64.EFI") => "\\EFI\\BOOT\\BOOTX64.EFI", (true, "KERNEL") => "/boot/KERNEL", (true, _) => "/boot/ospab.cfg",
            (false, "OSPABLDR.EFI") => "\\EFI\\ospab\\OSPABLDR.EFI", (false, "ospab.cfg") => "\\EFI\\ospab\\ospab.cfg", _ => "\\EFI\\ospab\\KERNEL",
        }, ok);
    }
    let sig_ok = { let mut b = [0u8; 512]; disk_read(d.index, p.esp.start, 1, &mut b) && b[510] == 0x55 && b[511] == 0xAA };
    push("ESP boot sector intact", sig_ok);
    if let Some((s, n)) = p.bios {
        let st2 = &img.bios[0x800..];
        let mut mbr = [0u8; 512];
        let mut ok = disk_read(d.index, 0, 1, &mut mbr)
            && mbr[..0x40] == img.bios[..0x40] && mbr[0x48..446] == img.bios[0x48..446]
            && u64::from_le_bytes(mbr[0x40..0x48].try_into().unwrap()) == s;
        for k in 0..n {
            let mut sec = [0u8; 512];
            let from = k as usize * 512;
            let m = (st2.len() - from).min(512);
            ok = ok && disk_read(d.index, s + k, 1, &mut sec) && sec[..m] == st2[from..from + m];
        }
        push("BIOS boot code", ok);
    }
    let mut idb = [0u8; 512];
    push("Identity record", disk_read(d.index, p.aet.start, 1, &mut idb) && idb == p.identity);
    push("Persistence area found by kernel", ospab_os::fs::disk_sync::base_lba(d.index) == Some(p.aet.start + 8));
    checks
}

// ── Done ─────────────────────────────────────────────────────────────────────
fn page_done(d: &VDisk, p: &CPlan, cfg: &Config, checks: &[Check], ok: bool) {
    slog("[CUSTOM] page: done\r\n");
    let (title, tfg) = if ok { ("Installation complete", FG_OK) } else { ("Installation finished with problems", FG_WARN) };
    chrome(5, tr(title), tfg, tr("The custom layout has been written to the disk."),
           &[("Enter", "Reboot now"), ("Esc", "Back to shell")]);
    let (border, fill) = if ok { (FG_OK, OK_BG) } else { (FG_WARN, WARN_BG) };
    draw_box(R_BODY, 5, border, fill, "");
    Pen::at(3, R_BODY + 1).on(fill).put(if ok { "\u{2713}  " } else { "!  " }, border).put("ospab.os: ", FG_TITLE).raw(&format!("/dev/{}", d.name()), FG_TITLE);
    Pen::at(6, R_BODY + 2).on(fill).raw(&format!("ESP #{} {}  \u{00B7}  AETERNA #{} {}  LBA {}..{}", p.esp.slot.unwrap() + 1,
        if p.esp_format { tr("formatted") } else { tr("kept") }, p.aet.slot.unwrap() + 1, fmt_secs(p.aet.sectors()), p.aet.start, p.aet.end), FG_DIM);
    Pen::at(6, R_BODY + 3).on(fill).raw(&format!("{}  \u{00B7}  {}", cfg.hostname(), LOCALES[cfg.locale]), FG_DIM);
    t(2, R_BODY + 6, tr("Verification"), FG_TITLE);
    draw_checks(R_BODY + 7, checks);
    let mut r = R_BODY + 7 + ((checks.len() + 1) / 2) as u64 + 1;
    if p.esp_format {
        t(2, r, tr("UEFI boots \\EFI\\BOOT\\BOOTX64.EFI of the ESP."), FG);
        r += 1;
        t(2, r, tr(if p.bios.is_some() { "BIOS boots the MBR loader (stage 2 in the BIOS boot partition)." } else { "BIOS boot is not installed: UEFI only." }), FG);
    } else {
        t(2, r, tr("The firmware boot list was NOT changed. Choose \\EFI\\ospab\\OSPABLDR.EFI in the firmware boot menu,"), FG);
        t(2, r + 1, &format!("{} efibootmgr -c -d /dev/{} -p {} -L ospab.os -l '\\EFI\\ospab\\OSPABLDR.EFI'", tr("or from Linux:"), d.name(), p.esp.slot.unwrap() + 1), ACCENT);
    }
    drain_keys();
    loop {
        match key() {
            '\n' | 'r' | 'R' => {
                fill_cells(0, rows() - 1, cols(), 1, BAR_BG);
                abs_text(2, rows() - 1, "Syncing disks and rebooting\u{2026}", FG_TITLE, BAR_BG);
                disk_flush(d.index);
                if ospab_os::fs::disk_sync::is_dirty() { ospab_os::fs::disk_sync::sync_filesystem(); }
                slog("[INSTALLER] rebooting\r\n");
                ospab_os::acpi::reboot();
                return;
            }
            ESC | 'q' | 'Q' | CTRL_C => return,
            _ => {}
        }
    }
}
