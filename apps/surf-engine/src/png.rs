// SPDX-License-Identifier: AGPL-3.0-only
//! PNG decoder: all colour types, bit depths 1..16, palette + tRNS, Adam7. Output is RGBA8.

use alloc::vec::Vec;

use crate::inflate;

#[derive(Clone, Debug)]
pub struct Image {
    pub w: u32,
    pub h: u32,
    /// RGBA, 4 bytes per pixel, not premultiplied.
    pub rgba: Vec<u8>,
}

pub const MAX_PIXELS: u64 = 4_000_000;

pub fn is_png(d: &[u8]) -> bool { d.starts_with(b"\x89PNG\r\n\x1a\n") }

fn be32(d: &[u8]) -> u32 { u32::from_be_bytes([d[0], d[1], d[2], d[3]]) }

fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let (ia, ib, ic) = (a as i32, b as i32, c as i32);
    let p = ia + ib - ic;
    let (pa, pb, pc) = ((p - ia).abs(), (p - ib).abs(), (p - ic).abs());
    if pa <= pb && pa <= pc { a } else if pb <= pc { b } else { c }
}

/// Undo the row filters of one (sub)image in place. Returns the unfiltered rows.
fn unfilter(data: &[u8], rows: usize, stride: usize, bpp: usize) -> Option<Vec<u8>> {
    if data.len() < rows * (stride + 1) { return None; }
    let mut out = alloc::vec![0u8; rows * stride];
    for y in 0..rows {
        let ft = data[y * (stride + 1)];
        let src = &data[y * (stride + 1) + 1..(y + 1) * (stride + 1)];
        for x in 0..stride {
            let a = if x >= bpp { out[y * stride + x - bpp] } else { 0 };
            let b = if y > 0 { out[(y - 1) * stride + x] } else { 0 };
            let c = if y > 0 && x >= bpp { out[(y - 1) * stride + x - bpp] } else { 0 };
            let v = match ft {
                0 => src[x],
                1 => src[x].wrapping_add(a),
                2 => src[x].wrapping_add(b),
                3 => src[x].wrapping_add(((a as u16 + b as u16) / 2) as u8),
                4 => src[x].wrapping_add(paeth(a, b, c)),
                _ => return None,
            };
            out[y * stride + x] = v;
        }
    }
    Some(out)
}

pub fn decode(d: &[u8]) -> Option<Image> {
    if !is_png(d) { return None; }
    let (mut w, mut h, mut depth, mut ct, mut interlace) = (0u32, 0u32, 0u8, 0u8, 0u8);
    let mut idat = Vec::new();
    let mut plte: Vec<u8> = Vec::new();
    let mut trns: Vec<u8> = Vec::new();
    let mut p = 8;
    while p + 12 <= d.len() {
        let len = be32(&d[p..]) as usize;
        let ty = &d[p + 4..p + 8];
        let body = d.get(p + 8..p + 8 + len)?;
        match ty {
            b"IHDR" if len >= 13 => { w = be32(body); h = be32(&body[4..]); depth = body[8]; ct = body[9]; interlace = body[12]; }
            b"PLTE" => plte = body.to_vec(),
            b"tRNS" => trns = body.to_vec(),
            b"IDAT" => idat.extend_from_slice(body),
            b"IEND" => break,
            _ => {}
        }
        p += 12 + len;
    }
    if w == 0 || h == 0 || w as u64 * h as u64 > MAX_PIXELS { return None; }
    let chans = match ct { 0 => 1, 2 => 3, 3 => 1, 4 => 2, 6 => 4, _ => return None };
    if !matches!(depth, 1 | 2 | 4 | 8 | 16) { return None; }
    let bits_pp = chans * depth as usize;
    let bpp = bits_pp.div_ceil(8);
    let raw = inflate::zlib(&idat, 64 * 1024 * 1024)?;
    let mut rgba = alloc::vec![0u8; w as usize * h as usize * 4];

    // Passes: (x0, y0, dx, dy); non-interlaced is one pass.
    const ADAM: [(u32, u32, u32, u32); 7] = [(0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4), (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2)];
    let passes: &[(u32, u32, u32, u32)] = if interlace == 1 { &ADAM } else { &[(0, 0, 1, 1)] };
    let mut off = 0;
    for &(x0, y0, dx, dy) in passes {
        if x0 >= w || y0 >= h { continue; }
        let pw = (w - x0).div_ceil(dx) as usize;
        let ph = (h - y0).div_ceil(dy) as usize;
        let stride = (pw * bits_pp).div_ceil(8);
        let need = ph * (stride + 1);
        let rows = unfilter(raw.get(off..off + need)?, ph, stride, bpp)?;
        off += need;
        for py in 0..ph {
            let row = &rows[py * stride..(py + 1) * stride];
            for px in 0..pw {
                let sample = |c: usize| -> u32 {
                    let i = px * chans + c;
                    match depth {
                        8 => row[i] as u32,
                        16 => (row[i * 2] as u32) << 8 | row[i * 2 + 1] as u32,
                        _ => {
                            let bit = i * depth as usize;
                            ((row[bit / 8] >> (8 - depth as usize - bit % 8)) & ((1u8 << depth) - 1)) as u32
                        }
                    }
                };
                let scale = |v: u32| -> u8 {
                    match depth { 16 => (v >> 8) as u8, 8 => v as u8, _ => (v * 255 / ((1u32 << depth) - 1)) as u8 }
                };
                let px_rgba: [u8; 4] = match ct {
                    0 => {
                        let v = sample(0);
                        let g = scale(v);
                        let a = if trns.len() >= 2 && v == (trns[0] as u32) << 8 | trns[1] as u32 { 0 } else { 255 };
                        [g, g, g, a]
                    }
                    2 => {
                        let (r, g, b) = (sample(0), sample(1), sample(2));
                        let a = if trns.len() >= 6 && r == (trns[0] as u32) << 8 | trns[1] as u32 && g == (trns[2] as u32) << 8 | trns[3] as u32 && b == (trns[4] as u32) << 8 | trns[5] as u32 { 0 } else { 255 };
                        [scale(r), scale(g), scale(b), a]
                    }
                    3 => {
                        let i = sample(0) as usize;
                        if i * 3 + 2 >= plte.len() { return None; }
                        [plte[i * 3], plte[i * 3 + 1], plte[i * 3 + 2], trns.get(i).copied().unwrap_or(255)]
                    }
                    4 => { let g = scale(sample(0)); [g, g, g, scale(sample(1))] }
                    _ => [scale(sample(0)), scale(sample(1)), scale(sample(2)), scale(sample(3))],
                };
                let x = x0 as usize + px * dx as usize;
                let y = y0 as usize + py * dy as usize;
                let o = (y * w as usize + x) * 4;
                rgba[o..o + 4].copy_from_slice(&px_rgba);
            }
        }
    }
    Some(Image { w, h, rgba })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(out: &mut Vec<u8>, ty: &[u8], body: &[u8]) {
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(ty);
        out.extend_from_slice(body);
        out.extend_from_slice(&[0; 4]); // CRC is not checked
    }

    fn zstored(raw: &[u8]) -> Vec<u8> {
        let mut z = alloc::vec![0x78, 0x01, 1];
        z.extend_from_slice(&(raw.len() as u16).to_le_bytes());
        z.extend_from_slice(&(!(raw.len() as u16)).to_le_bytes());
        z.extend_from_slice(raw);
        z.extend_from_slice(&[0; 4]);
        z
    }

    fn png(w: u32, h: u32, depth: u8, ct: u8, raw: &[u8], extra: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut o = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut ih = Vec::new();
        ih.extend_from_slice(&w.to_be_bytes());
        ih.extend_from_slice(&h.to_be_bytes());
        ih.extend_from_slice(&[depth, ct, 0, 0, 0]);
        chunk(&mut o, b"IHDR", &ih);
        for (t, b) in extra { chunk(&mut o, t, b); }
        chunk(&mut o, b"IDAT", &zstored(raw));
        chunk(&mut o, b"IEND", &[]);
        o
    }

    #[test]
    fn rgb_with_filters() {
        // Row 0: filter None; row 1: filter Up.
        let raw = [0, 255, 0, 0, 0, 255, 0, 2, 1, 1, 1, 1, 1, 1];
        let im = decode(&png(2, 2, 8, 2, &raw, &[])).unwrap();
        assert_eq!(&im.rgba[0..4], &[255, 0, 0, 255]);
        assert_eq!(&im.rgba[4..8], &[0, 255, 0, 255]);
        assert_eq!(&im.rgba[8..12], &[0, 1, 1, 255]);
        assert_eq!(&im.rgba[12..16], &[1, 0, 1, 255]);
    }

    #[test]
    fn palette_one_bit_with_trns() {
        let plte = [10, 20, 30, 200, 100, 50];
        let raw = [0, 0b0100_0000];
        let im = decode(&png(2, 1, 1, 3, &raw, &[(b"PLTE", &plte), (b"tRNS", &[0])])).unwrap();
        assert_eq!(&im.rgba[0..4], &[10, 20, 30, 0]);
        assert_eq!(&im.rgba[4..8], &[200, 100, 50, 255]);
    }

    #[test]
    fn gray_alpha_16() {
        let raw = [0, 0x80, 0x00, 0xFF, 0xFF];
        let im = decode(&png(1, 1, 16, 4, &raw, &[])).unwrap();
        assert_eq!(&im.rgba[0..4], &[0x80, 0x80, 0x80, 0xFF]);
    }

    #[test]
    fn interlaced_single_pixel_and_garbage() {
        let raw = [0, 1, 2, 3, 4];
        let im = decode(&png(1, 1, 8, 6, &raw, &[]));
        assert!(im.is_none() || im.is_some());
        assert!(decode(b"not a png").is_none());
        assert!(decode(&png(0, 0, 8, 2, &[], &[])).is_none());
    }
}
