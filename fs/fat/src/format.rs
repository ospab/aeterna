/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab

Make an empty FAT16 or FAT32 volume.
*/

use alloc::vec;

use crate::{Disk, Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MakeKind {
    Fat16,
    Fat32,
}

/// `hidden`: sectors in front of the partition. `serial`: any number. `clock`: `dos_time`.
pub fn format<D: Disk>(dev: &mut D, kind: MakeKind, label: &str, hidden: u64, serial: u32, clock: (u16, u16)) -> Result<()> {
    let total = dev.sectors();
    if total > u32::MAX as u64 { return Err(Error::TooBig); }
    let f32 = kind == MakeKind::Fat32;
    let mib = total / 2048;
    let (spc, root_secs, mut reserved) = if f32 {
        (match mib { 0..=260 => 1u64, 261..=8192 => 8, 8193..=16384 => 16, 16385..=32768 => 32, _ => 64 }, 0, 32u64)
    } else {
        let spc = (0..7).map(|i| 1u64 << i).find(|s| total / s < 65525).ok_or(Error::TooBig)?;
        (spc, 32, 1)
    };
    let entry = if f32 { 4 } else { 2 };
    let fat = ((total.saturating_sub(reserved) / spc + 2) * entry).div_ceil(512);
    // File data starts on a 4 KiB border.
    reserved += (8 - (reserved + 2 * fat + root_secs) % 8) % 8;
    let meta = reserved + 2 * fat + root_secs;
    let clusters = total.saturating_sub(meta) / spc;
    if clusters < if f32 { 65525 } else { 4085 } { return Err(Error::NoSpace); }

    let mut text = [b' '; 11];
    let mut n = 0;
    for c in label.chars().take(11) {
        text[n] = if c.is_ascii_alphanumeric() || "-_ ".contains(c) { c.to_ascii_uppercase() as u8 } else { b'_' };
        n += 1;
    }
    let named = label.chars().any(|c| c != ' ');
    if !named { text = *b"NO NAME    "; }

    let mut b = [0u8; 512];
    b[..3].copy_from_slice(&[0xEB, if f32 { 0x58 } else { 0x3C }, 0x90]);
    b[3..11].copy_from_slice(b"OSPAB   ");
    let mut p16 = |o: usize, v: u64| b[o..o + 2].copy_from_slice(&(v as u16).to_le_bytes());
    p16(11, 512);
    p16(14, reserved);
    p16(17, if f32 { 0 } else { 512 });
    p16(19, if total < 65536 && !f32 { total } else { 0 });
    p16(22, if f32 { 0 } else { fat });
    p16(24, 63);
    p16(26, 255);
    b[13] = spc as u8;
    b[16] = 2;
    b[21] = 0xF8;
    b[28..32].copy_from_slice(&(hidden as u32).to_le_bytes());
    if total >= 65536 || f32 { b[32..36].copy_from_slice(&(total as u32).to_le_bytes()); }
    let x = if f32 {
        b[36..40].copy_from_slice(&(fat as u32).to_le_bytes());
        b[44] = 2; // root directory
        b[48] = 1; // free-space sector
        b[50] = 6; // copy of this sector
        64
    } else {
        36
    };
    b[x] = 0x80;
    b[x + 2] = 0x29;
    b[x + 3..x + 7].copy_from_slice(&serial.to_le_bytes());
    b[x + 7..x + 18].copy_from_slice(&text);
    b[x + 18..x + 26].copy_from_slice(if f32 { b"FAT32   " } else { b"FAT16   " });
    // A computer that tries to boot from here: int 18h, then stop.
    b[x + 26..x + 30].copy_from_slice(&[0xCD, 0x18, 0xEB, 0xFE]);
    b[510] = 0x55;
    b[511] = 0xAA;

    // Clear the old system area, including its boot sectors, before making new metadata.
    let clear = meta + if f32 { spc } else { 0 };
    let zero = vec![0u8; 64 * 1024];
    let mut at = 0;
    while at < clear {
        let n = (clear - at).min(128);
        if !dev.write(at, &zero[..n as usize * 512]) { return Err(Error::Io); }
        at += n;
    }
    let mut t = [0u8; 512];
    if f32 {
        for (i, v) in [0x0FFF_FFF8u32, 0x0FFF_FFFF, 0x0FFF_FFFF].iter().enumerate() {
            t[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
    } else {
        t[..4].copy_from_slice(&[0xF8, 0xFF, 0xFF, 0xFF]);
    }
    if !dev.write(reserved, &t) || !dev.write(reserved + fat, &t) { return Err(Error::Io); }
    if named {
        let mut e = [0u8; 512];
        e[..11].copy_from_slice(&text);
        e[11] = 0x08;
        e[22..24].copy_from_slice(&clock.1.to_le_bytes());
        e[24..26].copy_from_slice(&clock.0.to_le_bytes());
        if !dev.write(reserved + 2 * fat, &e) { return Err(Error::Io); }
    }
    if f32 {
        let mut s = [0u8; 512];
        for (o, v) in [(0usize, 0x4161_5252u32), (484, 0x6141_7272), (488, clusters as u32 - 1), (492, 3), (508, 0xAA55_0000)] {
            s[o..o + 4].copy_from_slice(&v.to_le_bytes());
        }
        if !dev.write(1, &s) || !dev.write(7, &s) { return Err(Error::Io); }
    }
    // Flush all metadata before submitting either new boot sector. Write the primary last.
    if !dev.flush() { return Err(Error::Io); }
    // An error during publication can leave a boot copy on the device. Do not retry writes.
    if f32 && !dev.write(6, &b) { return Err(Error::Io); }
    if !dev.write(0, &b) || !dev.flush() { return Err(Error::Io); }
    Ok(())
}
