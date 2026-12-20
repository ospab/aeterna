// SPDX-License-Identifier: AGPL-3.0-only
//! DEFLATE (RFC 1951) decoder with zlib (RFC 1950) and gzip (RFC 1952) wrappers.

use alloc::vec::Vec;

struct Bits<'a> {
    d: &'a [u8],
    pos: usize,
    bit: u32,
    n: u32,
}

impl<'a> Bits<'a> {
    fn need(&mut self, k: u32) -> Option<()> {
        while self.n < k {
            let b = *self.d.get(self.pos)?;
            self.pos += 1;
            self.bit |= (b as u32) << self.n;
            self.n += 8;
        }
        Some(())
    }
    fn get(&mut self, k: u32) -> Option<u32> {
        if k == 0 { return Some(0); }
        self.need(k)?;
        let v = self.bit & ((1u32 << k) - 1);
        self.bit >>= k;
        self.n -= k;
        Some(v)
    }
}

struct Huff {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huff {
    fn new(lengths: &[u8]) -> Huff {
        let mut counts = [0u16; 16];
        for &l in lengths { counts[l as usize] += 1; }
        counts[0] = 0;
        let mut offs = [0u16; 16];
        for i in 1..16 { offs[i] = offs[i - 1] + counts[i - 1]; }
        let mut symbols = alloc::vec![0u16; lengths.len()];
        for (s, &l) in lengths.iter().enumerate() {
            if l != 0 { symbols[offs[l as usize] as usize] = s as u16; offs[l as usize] += 1; }
        }
        Huff { counts, symbols }
    }
    fn decode(&self, b: &mut Bits) -> Option<u16> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..16 {
            code |= b.get(1)? as i32;
            let count = self.counts[len] as i32;
            if code - count < first { return self.symbols.get((index + (code - first)) as usize).copied(); }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        None
    }
}

const LBASE: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LEXT: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DBASE: [u16; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DEXT: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];

fn codes(b: &mut Bits, out: &mut Vec<u8>, lit: &Huff, dist: &Huff, limit: usize) -> Option<()> {
    loop {
        let s = lit.decode(b)? as usize;
        if s < 256 { out.push(s as u8); }
        else if s == 256 { return Some(()); }
        else {
            let s = s - 257;
            if s >= 29 { return None; }
            let len = LBASE[s] as usize + b.get(LEXT[s] as u32)? as usize;
            let ds = dist.decode(b)? as usize;
            if ds >= 30 { return None; }
            let d = DBASE[ds] as usize + b.get(DEXT[ds] as u32)? as usize;
            if d > out.len() { return None; }
            for _ in 0..len { let c = out[out.len() - d]; out.push(c); }
        }
        if out.len() > limit { return None; }
    }
}

/// Raw DEFLATE stream. `limit` caps the output size.
pub fn inflate(data: &[u8], limit: usize) -> Option<Vec<u8>> {
    let mut b = Bits { d: data, pos: 0, bit: 0, n: 0 };
    let mut out = Vec::new();
    loop {
        let last = b.get(1)?;
        match b.get(2)? {
            0 => {
                b.bit = 0;
                b.n = 0;
                let len = u16::from_le_bytes([*data.get(b.pos)?, *data.get(b.pos + 1)?]) as usize;
                b.pos += 4;
                out.extend_from_slice(data.get(b.pos..b.pos + len)?);
                b.pos += len;
            }
            1 => {
                let mut l = [0u8; 288];
                for (i, v) in l.iter_mut().enumerate() { *v = if i < 144 { 8 } else if i < 256 { 9 } else if i < 280 { 7 } else { 8 }; }
                codes(&mut b, &mut out, &Huff::new(&l), &Huff::new(&[5u8; 30]), limit)?;
            }
            2 => {
                let nlen = b.get(5)? as usize + 257;
                let ndist = b.get(5)? as usize + 1;
                let ncode = b.get(4)? as usize + 4;
                const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
                let mut cl = [0u8; 19];
                for &o in ORDER.iter().take(ncode) { cl[o] = b.get(3)? as u8; }
                let ch = Huff::new(&cl);
                let mut lens = alloc::vec![0u8; nlen + ndist];
                let mut i = 0;
                while i < nlen + ndist {
                    let s = ch.decode(&mut b)?;
                    if s < 16 { lens[i] = s as u8; i += 1; continue; }
                    let (v, rep) = match s {
                        16 => { if i == 0 { return None; } (lens[i - 1], 3 + b.get(2)? as usize) }
                        17 => (0, 3 + b.get(3)? as usize),
                        _ => (0, 11 + b.get(7)? as usize),
                    };
                    if i + rep > nlen + ndist { return None; }
                    for _ in 0..rep { lens[i] = v; i += 1; }
                }
                codes(&mut b, &mut out, &Huff::new(&lens[..nlen]), &Huff::new(&lens[nlen..]), limit)?;
            }
            _ => return None,
        }
        if out.len() > limit { return None; }
        if last == 1 { return Some(out); }
    }
}

/// zlib stream (2 byte header, deflate, Adler-32 ignored).
pub fn zlib(data: &[u8], limit: usize) -> Option<Vec<u8>> {
    if data.len() < 2 || data[0] & 0x0F != 8 || ((data[0] as u32) << 8 | data[1] as u32) % 31 != 0 { return None; }
    let skip = if data[1] & 0x20 != 0 { 6 } else { 2 };
    inflate(data.get(skip..)?, limit)
}

pub fn is_gzip(d: &[u8]) -> bool { d.len() > 18 && d[0] == 0x1F && d[1] == 0x8B && d[2] == 8 }

/// gzip member.
pub fn gunzip(d: &[u8], limit: usize) -> Option<Vec<u8>> {
    if !is_gzip(d) { return None; }
    let flg = d[3];
    let mut p = 10;
    if flg & 4 != 0 { p += 2 + u16::from_le_bytes([*d.get(p)?, *d.get(p + 1)?]) as usize; }
    for bit in [8u8, 16] {
        if flg & bit != 0 { while *d.get(p)? != 0 { p += 1; } p += 1; }
    }
    if flg & 2 != 0 { p += 2; }
    inflate(d.get(p..)?, limit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_block() {
        let d = [1, 3, 0, 0xFC, 0xFF, b'a', b'b', b'c'];
        assert_eq!(inflate(&d, 100).unwrap(), b"abc");
    }

    #[test]
    fn fixed_huffman_hello() {
        // zlib.compress(b"hello hello hello")
        let d = [120, 156, 203, 72, 205, 201, 201, 87, 200, 64, 144, 0, 58, 46, 6, 125];
        assert_eq!(zlib(&d, 100).unwrap(), b"hello hello hello");
    }

    #[test]
    fn gzip_wrapper() {
        let mut g = alloc::vec![0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 3];
        g.extend_from_slice(&[1, 3, 0, 0xFC, 0xFF, b'x', b'y', b'z']);
        g.extend_from_slice(&[0; 8]);
        assert_eq!(gunzip(&g, 100).unwrap(), b"xyz");
    }

    #[test]
    fn limit_and_garbage() {
        assert!(inflate(&[0xFF, 0xFF], 10).is_none());
        let d = [120, 156, 203, 72, 205, 201, 201, 87, 200, 64, 144, 0, 58, 46, 6, 125];
        assert!(zlib(&d, 5).is_none());
    }
}
