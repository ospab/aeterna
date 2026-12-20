/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab

Names of the devices in /dev: the disks, their partitions, /dev/null and /dev/zero.
The nodes are plain files with the name; the commands for disks (docs/en/disks.md) go to the
drivers themselves.
*/

use crate::drivers::{self, parttab};

/// Call after `drivers::init()`.
pub fn register_devices() {
    crate::fs::mkdir("/dev");
    crate::fs::write_file("/dev/null", b"");
    crate::fs::write_file("/dev/zero", b"\x00");
    for i in 0..drivers::disk_count() {
        crate::fs::write_file(&parttab::disk_path(i), b"block:disk");
        parttab::refresh_nodes(i);
    }
}
