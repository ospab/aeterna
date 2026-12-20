// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! A boot module containing complete, unmodified TMT files.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

const MAGIC: &[u8; 8] = b"AETPKG1\0";
const ZLIB_MAGIC: &[u8; 8] = b"AETPKZ1\0";
const HEADER: usize = MAGIC.len() + 4;

#[derive(Clone, Copy)]
pub(super) enum CatalogError {
    Invalid(&'static str),
    Memory(&'static str),
}

impl CatalogError {
    pub(super) fn detail(self) -> &'static str {
        match self {
            Self::Invalid(detail) | Self::Memory(detail) => detail,
        }
    }
}

impl From<&'static str> for CatalogError {
    fn from(detail: &'static str) -> Self {
        Self::Invalid(detail)
    }
}

pub(super) struct Member<'a> {
    pub data: &'a [u8],
    pub name: String,
    pub version: String,
    order: usize,
}

fn read_u32(data: &[u8]) -> Option<(usize, &[u8])> {
    let (word, remaining) = data.split_at_checked(4)?;
    let n = u32::from_le_bytes(word.try_into().ok()?);
    Some((usize::try_from(n).ok()?, remaining))
}

fn member(data: &[u8], minimum: usize) -> Option<(&[u8], &[u8])> {
    let (len, rest) = read_u32(data)?;
    if len == 0 || len < minimum {
        return None;
    }
    rest.split_at_checked(len)
}

/// An optional envelope: magic, expanded size as u64 LE, then one zlib stream.
pub(super) fn compressed(bytes: &[u8]) -> Result<Option<(usize, &[u8])>, &'static str> {
    let Some(wrapped) = bytes.strip_prefix(ZLIB_MAGIC) else { return Ok(None) };
    let (size, payload) = wrapped.split_at_checked(8).ok_or("missing expanded archive size")?;
    let declared = u64::from_le_bytes(size.try_into().map_err(|_| "invalid expanded archive size")?);
    let size = usize::try_from(declared).map_err(|_| "expanded archive size does not fit memory")?;
    if size < HEADER || size > isize::MAX as usize || payload.is_empty() {
        return Err("invalid expanded archive size or empty zlib stream");
    }
    Ok(Some((size, payload)))
}

/// Decode into a buffer already bounded by the caller. Check both lengths;
/// a valid stream followed by extra bytes must not be accepted.
pub(super) fn inflate_zlib(payload: &[u8], out: &mut [u8]) -> Result<(), &'static str> {
    use miniz_oxide::inflate::core::{decompress, inflate_flags, DecompressorOxide};
    use miniz_oxide::inflate::TINFLStatus;

    let mut state = DecompressorOxide::new();
    let flags = inflate_flags::TINFL_FLAG_PARSE_ZLIB_HEADER |
        inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
    let (status, consumed, produced) = decompress(&mut state, payload, out, 0, flags);
    if status != TINFLStatus::Done {
        return Err("invalid zlib stream or output exceeds declared size");
    }
    if consumed != payload.len() || produced != out.len() {
        return Err("zlib stream length does not match archive envelope");
    }
    Ok(())
}

/// Validate framing without allocating. The input's length, not a hard-coded
/// number of packages, bounds the count. Only expose members after validating
/// each TMT and all package names in the catalog.
pub(super) fn parse<'a>(
    bytes: &'a [u8],
    minimum: usize,
    mut validate_tmt: impl FnMut(&'a [u8]) -> Option<(String, String)>,
) -> Result<Vec<Member<'a>>, CatalogError> {
    let body = bytes.strip_prefix(MAGIC).ok_or("bad archive magic")?;
    let (count, data) = read_u32(body).ok_or("missing archive count")?;
    let entry_min = minimum.max(1).checked_add(4).ok_or("invalid minimum member size")?;
    if count == 0 || count > bytes.len().saturating_sub(HEADER) / entry_min {
        return Err("invalid archive count".into());
    }
    let mut rest = data;
    for _ in 0..count {
        (_, rest) = member(rest, minimum).ok_or("invalid archive member length")?;
    }
    if !rest.is_empty() {
        return Err("trailing bytes in archive".into());
    }

    let mut entries = Vec::new();
    rest = data;
    for order in 0..count {
        let (data, tail) = member(rest, minimum).ok_or("invalid archive member length")?;
        rest = tail;
        let (name, version) = validate_tmt(data).ok_or("invalid TMT in archive")?;
        entries.try_reserve(1).map_err(|_| CatalogError::Memory("not enough memory for archive catalog"))?;
        entries.push(Member { data, name, version, order });
    }
    entries.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    if entries.windows(2).any(|p| p[0].name == p[1].name) {
        return Err("duplicate package name".into());
    }
    entries.sort_unstable_by_key(|m| m.order);
    Ok(entries)
}

/// A TMT payload is a stream of path and content fields. Tomato still owns
/// package authorization, destination policy, and extraction.
pub(super) fn tmt_payload_valid(mut data: &[u8]) -> bool {
    while !data.is_empty() {
        let Some((path, rest)) = member(data, 1) else { return false };
        if core::str::from_utf8(path).is_err() {
            return false;
        }
        let Some((len, rest)) = read_u32(rest) else { return false };
        let Some((_, rest)) = rest.split_at_checked(len) else { return false };
        data = rest;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    fn archive(items: &[&[u8]]) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&(items.len() as u32).to_le_bytes());
        for item in items {
            bytes.extend_from_slice(&(item.len() as u32).to_le_bytes());
            bytes.extend_from_slice(item);
        }
        bytes
    }

    fn fake_tmt(item: &[u8]) -> Option<(String, String)> {
        let (name, version) = core::str::from_utf8(item).ok()?.split_once('@')?;
        Some((String::from(name), String::from(version)))
    }

    #[test]
    fn exposes_more_than_thirteen_members_in_original_order_without_copying_data() {
        let samples: Vec<_> = (0..20).rev().map(|n| format!("test-{n:02}@1")).collect();
        let inputs: Vec<_> = samples.iter().map(|v| v.as_bytes()).collect();
        let bytes = archive(&inputs);
        let result = parse(&bytes, 8, fake_tmt).map_err(CatalogError::detail).unwrap();
        assert_eq!(result.len(), 20);
        assert_eq!(result[0].name, "test-19");
        assert_eq!(result[19].name, "test-00");
        assert_eq!(result[19].version, "1");
        assert_eq!(result[0].data.as_ptr(), bytes[16..].as_ptr());
    }

    #[test]
    fn impossible_counts_lengths_and_trailing_bytes_are_rejected_before_tmt_validation() {
        let clean = archive(&[b"a@1", b"b@1"]);
        let mut huge = clean.clone();
        huge[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        let mut overrun = clean.clone();
        overrun[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        let mut trailing = clean.clone();
        trailing.push(1);
        let empty_item = archive(&[b"", b"b@1"]);
        let empty = archive(&[]);
        for bad in [&huge[..], &overrun, &trailing, &empty_item, &empty, &clean[..10], &clean[..clean.len() - 1]] {
            assert!(parse(bad, 1, |_| panic!("must validate framing first")).is_err());
        }
    }

    #[test]
    fn rejects_the_whole_archive_on_duplicate_or_invalid_members() {
        let dupe = archive(&[b"a@1", b"a@2"]);
        assert!(matches!(parse(&dupe, 1, fake_tmt), Err(CatalogError::Invalid("duplicate package name"))));
        let bad = archive(&[b"a@1", b"not-a-package"]);
        assert!(matches!(parse(&bad, 1, fake_tmt), Err(CatalogError::Invalid("invalid TMT in archive"))));
    }

    #[test]
    fn tmt_payload_requires_full_entries_and_utf8_paths() {
        let empty_file = b"\x01\0\0\0x\0\0\0\0";
        assert!(tmt_payload_valid(empty_file));
        assert!(!tmt_payload_valid(&empty_file[..8]));
        assert!(!tmt_payload_valid(b"\x01\0\0\0\xff\0\0\0\0"));
        assert!(!tmt_payload_valid(b"\x01\0\0\0x\xff\xff\xff\xff"));
    }

    #[test]
    fn zlib_envelope_and_original_archive_round_trip() {
        let raw = archive(&[b"first@1", b"second@1"]);
        let mut envelope = ZLIB_MAGIC.to_vec();
        envelope.extend_from_slice(&(raw.len() as u64).to_le_bytes());
        envelope.extend(miniz_oxide::deflate::compress_to_vec_zlib(&raw, 6));
        assert!(compressed(&raw).unwrap().is_none());
        let (size, payload) = compressed(&envelope).unwrap().unwrap();
        let mut out = alloc::vec![0; size];
        inflate_zlib(payload, &mut out).unwrap();
        assert_eq!(out, raw);
        assert_eq!(parse(&out, 1, fake_tmt).map_err(CatalogError::detail).unwrap().len(), 2);
    }

    #[test]
    fn zlib_rejects_bad_envelopes_truncation_trailers_and_size_mismatches() {
        let raw = archive(&[b"example@1"]);
        let good = miniz_oxide::deflate::compress_to_vec_zlib(&raw, 6);
        let mut out = alloc::vec![0; raw.len()];
        assert!(compressed(ZLIB_MAGIC).is_err());
        let mut envelope = ZLIB_MAGIC.to_vec();
        envelope.extend_from_slice(&u64::MAX.to_le_bytes());
        envelope.push(1);
        assert!(compressed(&envelope).is_err());
        assert!(inflate_zlib(&good[..good.len() - 1], &mut out).is_err());
        let mut trailing = good.clone();
        trailing.push(1);
        assert!(inflate_zlib(&trailing, &mut out).is_err());
        assert!(inflate_zlib(&good, &mut out[..raw.len() - 1]).is_err());
        out.push(0);
        assert!(inflate_zlib(&good, &mut out).is_err());
    }
}
