// SPDX-License-Identifier: AGPL-3.0-only
//! Read-only identity and assigned PCI BAR capture for the discrete AX210.
//! This is not a driver bind and does not establish a safe mapping size.

/// Linux iwlwifi's PCI table maps 8086:2725 to the discrete Ty transport.
/// A subsystem and radio profile must still be validated before device start.
pub fn is_candidate(vendor: u16, device: u16, class: u8, subclass: u8, header: u8) -> bool {
    (vendor, device, class, subclass) == (0x8086, 0x2725, 0x02, 0x80)
        && header & 0x7f == 0
}

/// Decode the assigned BAR0 base without any PCI config writes. Return no
/// address for unassigned, inaccessible, or unexpected BAR register values.
pub fn assigned_bar0(low: u32, high: u32) -> Option<u64> {
    if low == u32::MAX || high == u32::MAX || low & 7 != 4 {
        return None;
    }
    let base = ((high as u64) << 32) | (low & !0xf) as u64;
    if base == 0 { None } else { Some(base) }
}

/// Checked MMIO range. This validates geometry only; callers still need
/// exclusive device ownership and a platform-authorized MMIO reservation.
#[derive(Debug, PartialEq, Eq)]
pub struct MmioRange {
    base: u64,
    end: u64,
}

impl MmioRange {
    /// Validate the PCI-programmed base against an independently supplied
    /// BAR0 resource. Never infer the extent from BAR register bits or probe
    /// with writes merely to support inventory.
    pub fn from_assignment(
        low: u32,
        high: u32,
        resource_base: u64,
        resource_len: u64,
        physical_address_bits: u8,
    ) -> Option<Self> {
        if !(32..=52).contains(&physical_address_bits)
            || resource_len < 16
            || !resource_len.is_power_of_two()
            || resource_base & (resource_len - 1) != 0
            || assigned_bar0(low, high)? != resource_base
        {
            return None;
        }
        let end = resource_base.checked_add(resource_len)?;
        if end > (1u64 << physical_address_bits) {
            return None;
        }
        Some(Self { base: resource_base, end })
    }

    /// Validate an aligned 32-bit MMIO access fully inside BAR0. This returns
    /// a physical address only; it performs no mapping or device access.
    pub fn dword_address(&self, offset: u64) -> Option<u64> {
        if (offset & 3) != 0 {
            return None;
        }
        let address = self.base.checked_add(offset)?;
        if address.checked_add(4)? > self.end {
            return None;
        }
        Some(address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_probe_to_discrete_ax210_type_zero_endpoint() {
        assert!(is_candidate(0x8086, 0x2725, 2, 0x80, 0));
        assert!(is_candidate(0x8086, 0x2725, 2, 0x80, 0x80));
        assert!(!is_candidate(0x8086, 0x2723, 2, 0x80, 0));
        assert!(!is_candidate(0x8086, 0x51f0, 2, 0x80, 0));
        assert!(!is_candidate(0x8086, 0x2725, 2, 0x00, 0));
        assert!(!is_candidate(0x8086, 0x2725, 2, 0x80, 1));
    }

    #[test]
    fn reads_only_assigned_64_bit_memory_base() {
        assert_eq!(assigned_bar0(0xabc0_0004, 1), Some(0x1_abc0_0000));
        assert_eq!(assigned_bar0(0xabc0_000c, 0), Some(0xabc0_0000));
        for (low, high) in [(0, 0), (4, 0), (0x1001, 0), (0x1000, 0),
            (0x1006, 0), (u32::MAX, 0), (0x1004, u32::MAX)]
        {
            assert_eq!(assigned_bar0(low, high), None);
        }
    }

    #[test]
    fn resource_must_agree_with_bar_and_fit_measured_physical_width() {
        let low = 0xabc0_0004;
        let high = 1;
        let base = 0x1_abc0_0000;
        assert!(MmioRange::from_assignment(low, high, base, 0x8000, 40).is_some());
        assert!(MmioRange::from_assignment(low, high, base, 0x8000, 32).is_none());
        assert!(MmioRange::from_assignment(low, high, base, 0x8000, 64).is_none());
        assert!(MmioRange::from_assignment(low, high, base + 0x8000, 0x8000, 40).is_none());
        assert!(MmioRange::from_assignment(low, high, base, 0, 40).is_none());
        assert!(MmioRange::from_assignment(low, high, base, 0x9000, 40).is_none());
        assert!(MmioRange::from_assignment(low + 0x1000, high, base + 0x1000, 0x8000, 40).is_none());
    }

    #[test]
    fn dword_access_stops_at_exclusive_endpoint() {
        let limit = 1u64 << 40;
        let base = limit - 0x8000;
        let bar = MmioRange::from_assignment(base as u32 | 4, (base >> 32) as u32,
            base, 0x8000, 40).unwrap();
        assert_eq!(bar.dword_address(0), Some(base));
        assert_eq!(bar.dword_address(0x7ffc), Some(limit - 4));
        assert_eq!(bar.dword_address(0x7ffe), None);
        assert_eq!(bar.dword_address(0x8000), None);
        assert_eq!(bar.dword_address(u64::MAX - 3), None);
    }
}
