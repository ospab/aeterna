// SPDX-License-Identifier: AGPL-3.0-only
// Host contract test for the production adapter, with synthetic VFS and digest.
// rustc --edition=2021 --test drivers/tests/firmware_vfs_host.rs

extern crate alloc;

#[path = "../firmware.rs"]
mod firmware;
#[path = "../firmware_vfs.rs"]
mod firmware_vfs;

use vfs as fs;

mod core {
    pub mod fd {
        pub struct VfsFile {
            pub data: Vec<u8>,
            pub cursor: std::cell::Cell<usize>,
            pub readable: bool,
            pub writable: bool,
        }
        pub enum Kind { File(VfsFile), Other }
        pub struct Ofd { pub kind: Kind }
    }

    pub mod rights {
        pub fn details(_: &str) -> bool { super::super::vfs::MODE.with(|m| m.get() != 1) }
    }
}

mod vfs {
    use super::{core::fd::{Kind, Ofd, VfsFile}, firmware::*};
    use std::{cell::Cell, sync::Arc};

    std::thread_local! {
        pub static MODE: Cell<u8> = const { Cell::new(0) };
        pub static OPENS: Cell<usize> = const { Cell::new(0) };
    }
    pub const OPEN_READ: u64 = 0;
    pub enum NodeType { File }
    pub struct Stat { pub node_type: NodeType }

    pub fn stat(path: &str) -> Option<Stat> {
        path.starts_with("/usr/lib/firmware/intel/iwlwifi/").then_some(Stat { node_type: NodeType::File })
    }

    pub fn open_file(path: &str, mode: u64) -> Option<Arc<Ofd>> {
        assert_eq!(mode, OPEN_READ);
        OPENS.with(|count| count.set(count.get() + 1));
        let fault = MODE.with(Cell::get);
        let (mark, len) = match path {
            "/usr/lib/firmware/intel/iwlwifi/iwlwifi-ty-a0-gf-a0-89.ucode" => (11, AX210_TY_GF_UCODE_LEN),
            "/usr/lib/firmware/intel/iwlwifi/iwlwifi-ty-a0-gf-a0.pnvm" => (22, AX210_TY_GF_PNVM_LEN),
            _ => panic!("unexpected firmware path: {path}"),
        };
        assert!(path.ends_with(if mark == 11 { AX210_TY_GF_UCODE } else { AX210_TY_GF_PNVM }));
        if fault == 2 && mark == 22 {
            return Some(Arc::new(Ofd { kind: Kind::Other }));
        }
        let size = if fault == 3 && mark == 22 { len - 1 } else { len };
        Some(Arc::new(Ofd { kind: Kind::File(VfsFile {
            data: vec![mark; size], cursor: Cell::new(0), readable: true, writable: false,
        }) }))
    }

    pub fn file_read(file: &VfsFile, out: &mut [u8]) -> i64 {
        assert!(out.len() <= 16 * 1024);
        let cursor = file.cursor.get();
        let size = out.len().min(file.data.len() - cursor).min(1_021);
        out[..size].copy_from_slice(&file.data[cursor..cursor + size]);
        file.cursor.set(cursor + size);
        size as i64
    }
}

fn test_digest(bytes: &[u8]) -> [u8; 32] {
    let hex = match bytes[0] {
        11 => "0dbdd040e9a74be912d338e20931bba5f8389dfbab5d000c7afa276119034f2c",
        22 => "451eb38de69ca99c8e18e7618c83d1f2a2c3351db390b1687916f5b2f9479192",
        _ => panic!("unexpected test bytes"),
    };
    let mut result = [0; 32];
    for (i, value) in result.iter_mut().enumerate() {
        *value = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    result
}

#[test]
fn vfs_contract() {
    use firmware_vfs::{stage_ax210_ty_gf_files as stage, Ax210FirmwareFileError as Error};
    let mut u = vec![255; firmware::AX210_TY_GF_UCODE_LEN];
    let mut p = vec![255; firmware::AX210_TY_GF_PNVM_LEN];
    vfs::MODE.with(|m| m.set(1));
    assert!(matches!(stage(&mut u, &mut p, test_digest), Err(Error::MicrocodeUnavailable)));
    assert_eq!(vfs::OPENS.with(std::cell::Cell::get), 0);
    for fault in [2, 3] {
        vfs::MODE.with(|m| m.set(fault));
        assert!(stage(&mut u, &mut p, test_digest).is_err());
        assert!(u.iter().chain(&p).all(|&b| b == 0));
    }
    vfs::MODE.with(|m| m.set(0));
    assert!(matches!(stage(&mut u, &mut p, |_| [0; 32]), Err(Error::Stage(firmware::Ax210StageError::UnverifiedPair))));
    assert!(u.iter().chain(&p).all(|&b| b == 0));
    let (a, b) = stage(&mut u, &mut p, test_digest).unwrap().arrays();
    assert!(a.iter().all(|&b| b == 11));
    assert!(b.iter().all(|&b| b == 22));
}
