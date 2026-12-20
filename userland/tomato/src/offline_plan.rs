// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! A checked, read-only plan for an ordinary offline application package.

use super::{record_path, safe_path, tmt_parse_header, tmt_verify, valid_pkg_name, LOCAL_PATH,
            RIGHTS_DIR, SYSTEM_PKG, TMT_ARCH_ANY, TMT_ARCH_X64, TMT_HEADER_SIZE, TMT_VERSION};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlannedPathKind { Directory, File }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OfflinePlanError {
    Header, Checksum, Unsupported, Metadata, Payload, Path, Conflict,
}

pub struct OfflinePackagePlan<'a> {
    pub name: String,
    pub version: String,
    /// Full path names, parents before children, with no duplicates.
    pub directories: Vec<String>,
    /// Canonical absolute paths and slices of the checked TMT payload.
    pub files: Vec<(String, &'a [u8])>,
    pub receipt_path: String,
    pub receipt: String,
}

fn word(data: &mut &[u8]) -> Option<usize> {
    let (b, rest) = data.split_at_checked(4)?;
    *data = rest;
    usize::try_from(u32::from_le_bytes(b.try_into().ok()?)).ok()
}

fn field<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = word(data)?;
    let (bytes, rest) = data.split_at_checked(len)?;
    *data = rest;
    Some(bytes)
}

fn component(s: &str) -> bool {
    !s.is_empty() && s != "." && s != ".." && s.len() <= 255
        && !s.chars().any(|c| c.is_control() || c == '\\')
}

fn at_or_below(path: &str, base: &str) -> bool {
    path.strip_prefix(base).is_some_and(|tail| tail.is_empty() || tail.starts_with('/'))
}

fn add_dirs(dirs: &mut BTreeSet<String>, path: &str) {
    for (i, _) in path.match_indices('/').skip(1) { dirs.insert(String::from(&path[..i])); }
}

/// Verify one TMT from the boot medium, plan directories/files and build a Tomato receipt.
/// `occupied` answers from a read-only snapshot of the destination (including earlier plans).
/// This first slice refuses system/driver packages, declared rights and dependency resolution.
/// Checksums detect corruption; acceptance is not a signature or authorization to write.
pub fn plan_offline_package<'a>(data: &'a [u8], source: &str,
    occupied: impl Fn(&str) -> Option<PlannedPathKind>) -> Result<OfflinePackagePlan<'a>, OfflinePlanError> {
    use OfflinePlanError::*;
    let hdr = tmt_parse_header(data).ok_or(Header)?;
    if hdr.version != TMT_VERSION || hdr.flags != 0 || !matches!(hdr.arch, TMT_ARCH_ANY | TMT_ARCH_X64) {
        return Err(Unsupported);
    }
    if !valid_pkg_name(&hdr.name) || !valid_pkg_name(&hdr.pkg_version) { return Err(Header); }
    if hdr.name == SYSTEM_PKG { return Err(Unsupported); }
    let leaf = source.strip_prefix("/packages/").ok_or(Metadata)?;
    if leaf.contains('/') || !component(leaf) || !leaf.ends_with(".tmt") { return Err(Metadata); }

    let tail = &data[TMT_HEADER_SIZE..];
    let (meta, mut payload) = tail.split_at_checked(hdr.meta_len as usize).ok_or(Header)?;
    if payload.len() != hdr.payload_len as usize { return Err(Header); }
    if !tmt_verify(data) { return Err(Checksum); }
    let mut metadata = BTreeMap::new();
    for line in core::str::from_utf8(meta).map_err(|_| Metadata)?.lines() {
        let (key, value) = line.split_once('=').ok_or(Metadata)?;
        if !valid_pkg_name(key) || value.chars().any(char::is_control) || metadata.insert(key, value).is_some() {
            return Err(Metadata);
        }
    }
    if metadata.get("kind").is_some_and(|v| !v.is_empty()) || metadata.contains_key("driver_match")
        || metadata.get("depends").is_some_and(|v| !v.is_empty()) {
        return Err(Unsupported);
    }

    let receipt_path = record_path(&hdr.name);
    let mut dirs = BTreeSet::new();
    add_dirs(&mut dirs, &receipt_path);
    let mut paths = BTreeSet::new();
    let mut files = Vec::new();
    while !payload.is_empty() {
        let path = core::str::from_utf8(field(&mut payload).ok_or(Payload)?).map_err(|_| Path)?;
        let content = field(&mut payload).ok_or(Payload)?;
        let path = safe_path(path).ok_or(Path)?;
        if !path.split('/').skip(1).all(component) || at_or_below(&path, LOCAL_PATH)
            || at_or_below(&path, "/dev") { return Err(Path); }
        if at_or_below(&path, RIGHTS_DIR.trim_end_matches('/'))
            || at_or_below(&path, "/usr/lib/drivers") { return Err(Unsupported); }
        if occupied(&path).is_some() || !paths.insert(path.clone()) { return Err(Conflict); }
        add_dirs(&mut dirs, &path);
        files.push((path, content));
    }
    if files.is_empty() { return Err(Payload); }
    if occupied(&receipt_path).is_some() || dirs.iter().any(|p| {
        paths.contains(p) || occupied(p) == Some(PlannedPathKind::File)
    }) { return Err(Conflict); }

    let mut receipt = format!("name={}\nversion={}\ninstalled_from={}\n", hdr.name, hdr.pkg_version, source);
    for key in ["description", "gui"] {
        if let Some(value) = metadata.get(key) { receipt.push_str(&format!("{}={}\n", key, value)); }
    }
    for (path, _) in &files { receipt.push_str(&format!("file={}\n", path)); }
    Ok(OfflinePackagePlan { name: hdr.name, version: hdr.pkg_version, directories: dirs.into_iter().collect(),
        files, receipt_path, receipt })
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::{tmt_pack, TMT_ARCH_AA64};

    fn package(meta: &[(&str, &str)], files: &[(&str, &[u8])]) -> Vec<u8> {
        tmt_pack("hello-test", "1.0", TMT_ARCH_X64, meta, files)
    }

    fn plan(data: &[u8]) -> Result<OfflinePackagePlan<'_>, OfflinePlanError> {
        plan_offline_package(data, "/packages/hello-test-1.0.tmt", |_| None)
    }

    #[test]
    fn builds_exact_receipt_and_parent_order_without_copying_file_data() {
        let bytes = package(&[("description", "Hello sample")], &[("/usr/bin/hello-test", b"demo")]);
        let planned = plan(&bytes).unwrap();
        assert_eq!(planned.directories, ["/usr", "/usr/bin", "/var", "/var/lib", "/var/lib/tomato", LOCAL_PATH]);
        assert_eq!(planned.files, [(String::from("/usr/bin/hello-test"), &b"demo"[..])]);
        assert_eq!(planned.files[0].1.as_ptr(), bytes[bytes.len() - 4..].as_ptr());
        assert_eq!(planned.receipt_path, "/var/lib/tomato/local/hello-test");
        assert_eq!(planned.receipt, "name=hello-test\nversion=1.0\ninstalled_from=/packages/hello-test-1.0.tmt\ndescription=Hello sample\nfile=/usr/bin/hello-test\n");
    }

    #[test]
    fn rejects_corruption_and_wrong_architecture() {
        let mut bytes = package(&[], &[("/usr/bin/hello-test", b"demo")]);
        *bytes.last_mut().unwrap() ^= 1;
        assert!(matches!(plan(&bytes), Err(OfflinePlanError::Checksum)));
        let bytes = tmt_pack("hello-test", "1.0", TMT_ARCH_AA64, &[], &[("/usr/bin/hello-test", b"demo")]);
        assert!(matches!(plan(&bytes), Err(OfflinePlanError::Unsupported)));
    }

    #[test]
    fn rejects_out_of_scope_metadata_or_capabilities() {
        for meta in [[("kind", "system")], [("depends", "a")], [("driver_match", "x")]] {
            let bytes = package(&meta, &[("/usr/bin/hello-test", b"demo")]);
            assert!(matches!(plan(&bytes), Err(OfflinePlanError::Unsupported)));
        }
        let bytes = package(&[], &[("/usr/lib/rights/hello-test", b"demo")]);
        assert!(matches!(plan(&bytes), Err(OfflinePlanError::Unsupported)));
    }

    #[test]
    fn refuses_aliases_and_destination_conflicts_before_returning_a_plan() {
        let bytes = package(&[], &[("/usr/bin/hello-test", b"demo"), ("usr/bin/hello-test", b"again")]);
        assert!(matches!(plan(&bytes), Err(OfflinePlanError::Conflict)));
        let bytes = package(&[], &[("/usr/bin/hello-test", b"demo")]);
        let from = "/packages/hello-test-1.0.tmt";
        for reserved in ["/usr/bin/hello-test", "/usr/bin", "/var/lib/tomato/local/hello-test"] {
            assert!(matches!(plan_offline_package(&bytes, from, |p| (p == reserved).then_some(PlannedPathKind::File)),
                             Err(OfflinePlanError::Conflict)));
        }
        assert!(plan_offline_package(&bytes, from, |p| (p == "/usr/bin").then_some(PlannedPathKind::Directory)).is_ok());
    }
}
