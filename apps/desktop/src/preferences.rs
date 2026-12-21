// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab

extern crate alloc;
use alloc::{format, vec::Vec};
use core::sync::atomic::{AtomicU8, Ordering};

/// Bound the file read; the complete serialized style is less than one page.
pub(crate) const MAX_BYTES: usize = 4096;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum Snapshot {
    Missing,
    Contents(Vec<u8>),
    #[default]
    Unavailable,
}

impl Snapshot {
    pub(crate) fn bytes(&self) -> Option<&[u8]> {
        if let Self::Contents(bytes) = self { Some(bytes) } else { None }
    }
}

pub(crate) trait Store {
    fn snapshot(&mut self, path: &str) -> Snapshot;
    fn write(&mut self, path: &str, data: &[u8]) -> bool;
    fn replace(&mut self, from: &str, to: &str) -> bool;
    fn remove_staging(&mut self, path: &str);
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Status {
    #[default]
    Ready,
    Updated,
    Failed,
    ChangedOutsideDesktop,
}

impl Status {
    pub(crate) fn text(self) -> &'static str {
        match self {
            Self::Ready => "Appearance changes apply immediately.",
            Self::Updated => "Your appearance preferences file was updated.",
            Self::Failed => "Session only: preferences could not be saved.",
            Self::ChangedOutsideDesktop => "Session only: file changed elsewhere. Reopen Desktop to save.",
        }
    }
}

static STATUS: AtomicU8 = AtomicU8::new(Status::Ready as u8);

pub(crate) fn status() -> Status {
    match STATUS.load(Ordering::Relaxed) {
        n if n == Status::Updated as u8 => Status::Updated,
        n if n == Status::Failed as u8 => Status::Failed,
        n if n == Status::ChangedOutsideDesktop as u8 => Status::ChangedOutsideDesktop,
        _ => Status::Ready,
    }
}

pub(crate) fn set_status(status: Status) { STATUS.store(status as u8, Ordering::Relaxed); }

fn check_baseline(current: Snapshot, baseline: &Snapshot) -> Result<(), Status> {
    if current == Snapshot::Unavailable { return Err(Status::Failed); }
    if current != *baseline { return Err(Status::ChangedOutsideDesktop); }
    Ok(())
}

/// Compare against what this Desktop loaded (or last saved). A concurrent editor is
/// not locked by the VFS; check again immediately before the same-directory rename.
pub(crate) fn save(
    store: &mut impl Store, baseline: &mut Snapshot, path: &str, staging_id: &str, bytes: &[u8],
) -> Status {
    if *baseline == Snapshot::Unavailable || bytes.len() > MAX_BYTES {
        return Status::Failed;
    }
    if let Err(status) = check_baseline(store.snapshot(path), baseline) { return status; }
    let staging = format!("{}.pending-{}", path, staging_id);
    if store.snapshot(&staging) != Snapshot::Missing { return Status::Failed; }
    if !store.write(&staging, bytes) || store.snapshot(&staging).bytes() != Some(bytes) {
        store.remove_staging(&staging);
        return Status::Failed;
    }
    if let Err(status) = check_baseline(store.snapshot(path), baseline) {
        store.remove_staging(&staging);
        return status;
    }
    if !store.replace(&staging, path) {
        store.remove_staging(&staging);
        return Status::Failed;
    }
    *baseline = Snapshot::Contents(bytes.into());
    Status::Updated
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{collections::BTreeMap, string::String};

    const FILE: &str = "/home/test/.config/desktop.conf";
    const STAGING: &str = "/home/test/.config/desktop.conf.pending-42";
    const OLD: &[u8] = b"theme=day\n";
    const NEW: &[u8] = b"theme=night\n";
    const EDITED: &[u8] = b"accent=other\n";

    #[derive(Default)]
    struct Mock {
        files: BTreeMap<String, Vec<u8>>,
        partial_write: bool,
        mismatch: bool,
        no_rename: bool,
        external_change_at_write: bool,
    }

    impl Store for Mock {
        fn snapshot(&mut self, path: &str) -> Snapshot {
            self.files.get(path).cloned().map_or(Snapshot::Missing, Snapshot::Contents)
        }
        fn write(&mut self, path: &str, data: &[u8]) -> bool {
            assert_ne!(path, FILE);
            self.files.insert(path.into(), if self.partial_write || self.mismatch { b"the".to_vec() } else { data.into() });
            if self.external_change_at_write { self.files.insert(FILE.into(), EDITED.into()); }
            !self.partial_write
        }
        fn replace(&mut self, from: &str, to: &str) -> bool {
            if self.no_rename { return false; }
            let bytes = self.files.remove(from).unwrap();
            self.files.insert(to.into(), bytes);
            true
        }
        fn remove_staging(&mut self, path: &str) { self.files.remove(path); }
    }

    #[test]
    fn create_and_replace_update_the_baseline() {
        let mut store = Mock::default();
        let mut baseline = Snapshot::Missing;
        assert_eq!(save(&mut store, &mut baseline, FILE, "42", OLD), Status::Updated);
        assert_eq!(save(&mut store, &mut baseline, FILE, "43", NEW), Status::Updated);
        assert_eq!(baseline.bytes(), Some(NEW));
        assert_eq!(store.snapshot(FILE), baseline);
        assert_eq!(store.files.len(), 1);
    }

    #[test]
    fn staging_and_replace_failures_leave_previous_bytes() {
        for mode in 0..3 {
            let mut store = Mock { partial_write: mode == 0, mismatch: mode == 1, no_rename: mode == 2, ..Mock::default() };
            store.files.insert(FILE.into(), OLD.into());
            let mut baseline = store.snapshot(FILE);
            assert_eq!(save(&mut store, &mut baseline, FILE, "42", NEW), Status::Failed);
            assert_eq!(baseline.bytes(), Some(OLD));
            assert_eq!(store.snapshot(FILE).bytes(), Some(OLD));
            assert_eq!(store.snapshot(STAGING), Snapshot::Missing);
        }
    }

    #[test]
    fn another_editor_wins_if_detected_before_or_during_staging() {
        for during in [false, true] {
            let mut store = Mock { external_change_at_write: during, ..Mock::default() };
            let mut baseline = Snapshot::Contents(OLD.into());
            store.files.insert(FILE.into(), if during { OLD } else { EDITED }.into());
            assert_eq!(save(&mut store, &mut baseline, FILE, "42", NEW), Status::ChangedOutsideDesktop);
            assert_eq!(store.snapshot(FILE).bytes(), Some(EDITED));
            assert_eq!(store.snapshot(STAGING), Snapshot::Missing);
        }
    }

    #[test]
    fn unavailable_profile_and_existing_staging_are_not_overwritten() {
        let mut store = Mock::default();
        store.files.insert(STAGING.into(), OLD.into());
        assert_eq!(save(&mut store, &mut Snapshot::Missing, FILE, "42", NEW), Status::Failed);
        assert_eq!(store.snapshot(STAGING).bytes(), Some(OLD));
        assert_eq!(save(&mut store, &mut Snapshot::Unavailable, FILE, "43", NEW), Status::Failed);
        assert_eq!(store.files.len(), 1);
    }

    #[test]
    fn status_distinguishes_file_update_from_session_only() {
        for state in [Status::Ready, Status::Updated, Status::Failed, Status::ChangedOutsideDesktop] {
            set_status(state);
            assert_eq!(status(), state);
        }
        assert!(Status::Updated.text().contains("preferences file was updated"));
        assert!(Status::Failed.text().starts_with("Session only"));
        assert!(Status::ChangedOutsideDesktop.text().starts_with("Session only"));
        set_status(Status::Ready);
    }
}
