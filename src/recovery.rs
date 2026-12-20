/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab
Recovery: the boot entry with `mode=recovery`. The loader also chooses it by itself after two
boots in a row that did not reach the console (boot/common/update.rs, `boots=`).

Whoever sits at the machine may change the installed system here without a password: physical
access is the boundary. Documentation: docs/en/recovery.md.
*/
extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::plum::account::{self, out, read_line, wrong};

const MENU: &str = "
ospab.os Recovery

Everything here works without a password: whoever sits at this machine may use it.

  1  Reset the password of a user
  2  Add an administrator
  3  Boot the previous kernel (undo the last system update)
  4  Check the disk
  5  Console (as the administrator `live`, without a password)
  6  Restart
  7  Power off

Choose 1-7: ";

/// The menu. Returns when the user chooses the console; the caller then starts it.
pub fn run() {
    // The failed boots were seen: the next boot of the system gets its two tries again.
    if let Err(e) = crate::esp::reset_boot_count() {
        wrong(&format!("Recovery: the boot counter was not reset: {}", e));
    }
    loop {
        out(MENU);
        match read_line(false).trim() {
            "1" => reset_password(),
            "2" => add_admin(),
            "3" => previous_kernel(),
            "4" => crate::axon::disk_tools::run_fsck(&[]),
            "5" => return,
            "6" => crate::acpi::reboot(),
            "7" => crate::acpi::shutdown(),
            _ => wrong("Type a number from 1 to 7 and press Enter."),
        }
    }
}

/// A password typed twice; `None` when the two differ or it is empty.
fn new_password() -> Option<String> {
    out("New password: ");
    let a = read_line(true);
    out("Again: ");
    let b = read_line(true);
    if a.is_empty() {
        wrong("An empty password is not allowed.");
        return None;
    }
    if a != b {
        wrong("The two passwords differ.");
        return None;
    }
    Some(a)
}

fn reset_password() {
    let users = account::users();
    if users.is_empty() {
        return wrong("This system has no accounts. Choose 2 to add an administrator.");
    }
    let names: Vec<String> = users.iter().map(|a| {
        if a.admin { format!("{} (administrator)", a.name) } else { a.name.clone() }
    }).collect();
    out(&format!("\nUsers: {}\nUser: ", names.join(", ")));
    let name = read_line(false);
    let name = name.trim();
    if name.is_empty() {
        return;
    }
    let Some(p) = new_password() else { return };
    match account::recovery_set_password(name, &p) {
        Ok(()) => out(&format!("The password of {} is set.\n", name)),
        Err(e) => wrong(e),
    }
}

fn add_admin() {
    out("\nName of the new administrator: ");
    let name = read_line(false);
    let name = name.trim();
    if name.is_empty() {
        return;
    }
    let Some(p) = new_password() else { return };
    match account::recovery_add_admin(name, &p) {
        Ok(()) => out(&format!("{} is an administrator now.\n", name)),
        Err(e) => wrong(e),
    }
}

fn previous_kernel() {
    out("\nThe system will boot the kernel it had before the last update. Continue? [y/N] ");
    if !matches!(read_line(false).trim(), "y" | "Y" | "yes") {
        return;
    }
    match crate::esp::use_previous_kernel() {
        Ok(m) => out(&format!("{}\n", m)),
        Err(e) => wrong(&e),
    }
}
