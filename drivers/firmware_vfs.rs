// SPDX-License-Identifier: AGPL-3.0-only

use super::firmware::{
    ax210_ty_gf_candidate_lengths, ax210_ty_gf_candidate_matches, stage_ax210_pair,
    Ax210StageError, VerifiedAx210Images,
};
use crate::{core::{fd::Kind, rights}, fs as vfs};

const UCODE: &str = "/usr/lib/firmware/intel/iwlwifi/iwlwifi-ty-a0-gf-a0-89.ucode";
const PNVM: &str = "/usr/lib/firmware/intel/iwlwifi/iwlwifi-ty-a0-gf-a0.pnvm";
const READ_CHUNK: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ax210FirmwareFileError {
    WrongBufferSizes,
    MicrocodeUnavailable,
    PnvmUnavailable,
    Stage(Ax210StageError),
}

/// Open the fixed firmware paths using the current task's normal read
/// permissions. Call only in process context once PCI/RF identity is matched.
/// Run the existing trusted SHA-256 implementation provided by the caller.
/// This stages data, but makes no device writes and requests no privilege.
pub fn stage_ax210_ty_gf_files<'a>(
    ucode: &'a mut [u8],
    pnvm: &'a mut [u8],
    sha256: impl Fn(&[u8]) -> [u8; 32],
) -> Result<VerifiedAx210Images<'a>, Ax210FirmwareFileError> {
    ucode.fill(0);
    pnvm.fill(0);
    if !ax210_ty_gf_candidate_lengths(ucode.len(), pnvm.len()) {
        return Err(Ax210FirmwareFileError::WrongBufferSizes);
    }

    fn open_regular(path: &str) -> Option<alloc::sync::Arc<crate::core::fd::Ofd>> {
        if !rights::details(path) {
            return None;
        }
        let opened = vfs::open_file(path, vfs::OPEN_READ)?;
        if !matches!(&opened.kind, Kind::File(f) if f.readable && !f.writable)
            || !matches!(vfs::stat(path)?.node_type, vfs::NodeType::File)
        {
            return None;
        }
        Some(opened)
    }

    let ucode_fd = open_regular(UCODE).ok_or(Ax210FirmwareFileError::MicrocodeUnavailable)?;
    let pnvm_fd = open_regular(PNVM).ok_or(Ax210FirmwareFileError::PnvmUnavailable)?;
    let (Kind::File(ucode_file), Kind::File(pnvm_file)) = (&ucode_fd.kind, &pnvm_fd.kind)
    else {
        return Err(Ax210FirmwareFileError::MicrocodeUnavailable);
    };

    stage_ax210_pair(
        ucode,
        pnvm,
        |out| {
            let len = out.len().min(READ_CHUNK);
            usize::try_from(vfs::file_read(ucode_file, &mut out[..len]))
        },
        |out| {
            let len = out.len().min(READ_CHUNK);
            usize::try_from(vfs::file_read(pnvm_file, &mut out[..len]))
        },
        |u, p| ax210_ty_gf_candidate_matches(u, p, sha256),
    )
    .map_err(Ax210FirmwareFileError::Stage)
}
