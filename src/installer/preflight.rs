//! Bounds for the existing installer format, not for the Live catalog.

/// Sum of the selected .tmt files on the Packages page.
pub(crate) const PACKAGE_BUDGET: usize = 6 * 1024 * 1024;
/// Sector-padded, serialized snapshot in the legacy on-disk reservation.
pub(crate) const LEGACY_STORE_LIMIT: usize = 8 * 1024 * 1024;

pub(crate) fn packages_fit(bytes: usize) -> bool {
    bytes <= PACKAGE_BUDGET
}

pub(crate) fn legacy_store_fits(bytes: usize) -> bool {
    bytes <= LEGACY_STORE_LIMIT
}

pub(crate) fn package_staging_allowed(installer_boot: bool, persistent_root: bool, mounted_disk: bool) -> bool {
    installer_boot && !persistent_root && !mounted_disk
}

#[derive(Clone, Copy)]
pub(crate) enum DiskState {
    NoWrites,
    WritesAttempted,
}

impl DiskState {
    pub(crate) fn notice(self) -> &'static str {
        match self {
            Self::NoWrites => "The installer did not write to the disk.",
            Self::WritesAttempted => "The target disk may have been partly written.",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_selector_counts_tmt_bytes_not_capacity_of_legacy_store() {
        assert!(packages_fit(PACKAGE_BUDGET));
        assert!(!packages_fit(PACKAGE_BUDGET + 1));
        assert!(legacy_store_fits(PACKAGE_BUDGET + 512));
    }

    #[test]
    fn serialized_legacy_image_accepts_last_sector_not_one_more() {
        assert!(legacy_store_fits(LEGACY_STORE_LIMIT));
        assert!(!legacy_store_fits(LEGACY_STORE_LIMIT + 512));
    }

    #[test]
    fn package_staging_requires_a_dedicated_ram_only_installer() {
        assert!(package_staging_allowed(true, false, false));
        assert!(!package_staging_allowed(false, false, false));
        assert!(!package_staging_allowed(true, true, false));
        assert!(!package_staging_allowed(true, false, true));
    }

    #[test]
    fn refuses_before_writes_without_promising_the_disk_is_untouched_after_write_errors() {
        assert_eq!(DiskState::NoWrites.notice(), "The installer did not write to the disk.");
        assert_eq!(DiskState::WritesAttempted.notice(), "The target disk may have been partly written.");
    }
}
