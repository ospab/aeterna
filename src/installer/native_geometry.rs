/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab
*/

//! Checked sector geometry for a native AeternaFS installer target.
//!
//! This models the current erase installer's GPT layout: 32 sectors of entries plus a header
//! at either end of a disk of 512-byte sectors. It neither validates a partition table nor
//! authorizes access to a disk.

const GPT_FIRST_USABLE: u64 = 34;
const GPT_LAST_USABLE_FROM_END: u64 = 34;
const ROOT_HEADER_SECTORS: u64 = 8;
const LEGACY_RESERVED_SECTORS: u64 = 16_384;
const SECTORS_PER_BLOCK: u64 = 8;
const MIN_NATIVE_SECTORS: u64 = 2_048;

/// A checked native range inside the supplied data partition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeArea {
    legacy_first: u64,
    native_first: u64,
    native_sectors: u64,
}

impl NativeArea {
    /// Start of the reserved legacy area; it is not part of the native range.
    pub const fn legacy_first_lba(self) -> u64 {
        self.legacy_first
    }

    /// First sector of the native AeternaFS range.
    pub const fn native_first_lba(self) -> u64 {
        self.native_first
    }

    /// Number of 512-byte sectors, rounded down to whole AeternaFS blocks.
    pub const fn native_sectors(self) -> u64 {
        self.native_sectors
    }
}

/// Why the target geometry was rejected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GeometryError {
    DiskTooSmall,
    PartitionBounds,
    Overflow,
    NativeAreaTooSmall,
}

/// Compute the native range for an inclusive partition on the installer's GPT layout.
/// The result does not check other partitions, actual media identity, or byte-offset arithmetic.
pub const fn checked_native_area(
    disk_sectors: u64,
    partition_first: u64,
    partition_last: u64,
) -> Result<NativeArea, GeometryError> {
    let last_usable = match disk_sectors.checked_sub(GPT_LAST_USABLE_FROM_END) {
        Some(last) if last >= GPT_FIRST_USABLE => last,
        _ => return Err(GeometryError::DiskTooSmall),
    };
    if partition_first < GPT_FIRST_USABLE
        || partition_first > partition_last
        || partition_last > last_usable
    {
        return Err(GeometryError::PartitionBounds);
    }
    let partition_end = match partition_last.checked_add(1) {
        Some(end) => end,
        None => return Err(GeometryError::Overflow),
    };
    let legacy_first = match partition_first.checked_add(ROOT_HEADER_SECTORS) {
        Some(first) => first,
        None => return Err(GeometryError::Overflow),
    };
    let native_first = match legacy_first.checked_add(LEGACY_RESERVED_SECTORS) {
        Some(first) => match first.checked_add(SECTORS_PER_BLOCK - 1) {
            Some(aligned_end) => aligned_end & !(SECTORS_PER_BLOCK - 1),
            None => return Err(GeometryError::Overflow),
        },
        None => return Err(GeometryError::Overflow),
    };
    let native_sectors = match partition_end.checked_sub(native_first) {
        Some(sectors) => sectors & !(SECTORS_PER_BLOCK - 1),
        None => return Err(GeometryError::NativeAreaTooSmall),
    };
    if native_sectors < MIN_NATIVE_SECTORS {
        return Err(GeometryError::NativeAreaTooSmall);
    }
    Ok(NativeArea { legacy_first, native_first, native_sectors })
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn area(disk: u64, first: u64, last: u64) -> NativeArea {
        match checked_native_area(disk, first, last) {
            Ok(area) => area,
            Err(_) => panic!("valid geometry rejected"),
        }
    }

    const fn accepted() {
        let a = area(262_144, 133_120, 262_110);
        assert!(a.legacy_first_lba() == 133_128);
        assert!(a.native_first_lba() == 149_512);
        assert!(a.native_sectors() == 112_592);

        let a = area(20_000, 34, 18_479);
        assert!(a.legacy_first_lba() == 42);
        assert!(a.native_first_lba() == 16_432);
        assert!(a.native_sectors() == 2_048);
        assert!(area(20_000, 34, 18_486).native_sectors() == 2_048);
        assert!(area(20_000, 34, 18_487).native_sectors() == 2_056);

        let mut first = 34;
        while first < 42 {
            let a = area(20_000, first, 19_966);
            assert!(a.native_first_lba() % 8 == 0);
            assert!(a.native_sectors() % 8 == 0);
            let end = a.native_first_lba() + a.native_sectors();
            assert!(end <= 19_967 && 19_967 - end < 8);
            assert!(a.native_first_lba() >= a.legacy_first_lba() + 16_384);
            assert!(a.native_first_lba() - (a.legacy_first_lba() + 16_384) < 8);
            first += 1;
        }
    }

    const fn rejected() {
        assert!(matches!(checked_native_area(0, 0, 0), Err(GeometryError::DiskTooSmall)));
        assert!(matches!(checked_native_area(67, 34, 34), Err(GeometryError::DiskTooSmall)));
        assert!(matches!(checked_native_area(20_000, 33, 18_479), Err(GeometryError::PartitionBounds)));
        assert!(matches!(checked_native_area(20_000, 100, 99), Err(GeometryError::PartitionBounds)));
        assert!(matches!(checked_native_area(20_000, 34, 19_967), Err(GeometryError::PartitionBounds)));
        assert!(matches!(checked_native_area(20_000, 34, u64::MAX), Err(GeometryError::PartitionBounds)));
        assert!(matches!(checked_native_area(20_000, 34, 16_400), Err(GeometryError::NativeAreaTooSmall)));
        assert!(matches!(checked_native_area(20_000, 34, 18_478), Err(GeometryError::NativeAreaTooSmall)));
        assert!(matches!(
            checked_native_area(u64::MAX, u64::MAX - 100, u64::MAX - 34),
            Err(GeometryError::Overflow)
        ));
    }

    const _: () = { accepted(); rejected(); };

    #[test]
    fn aligns_and_preserves_reservations() { accepted(); }

    #[test]
    fn refuses_bad_short_or_overflowing_ranges() { rejected(); }
}
