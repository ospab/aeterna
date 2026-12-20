// SPDX-License-Identifier: AGPL-3.0-only
// Bounded staging only. Chipset drivers must still validate image identity,
// format and applicable vendor policy before any device write.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StageError {
    Empty,
    Read,
    Truncated,
    Oversized,
}

/// Read exactly the externally specified image length into caller-owned storage.
/// The callback must return zero only at EOF. After any error the entire output
/// is cleared; callers must never upload a failed result.
pub fn stage_exact<E>(
    storage: &mut [u8],
    mut read: impl FnMut(&mut [u8]) -> Result<usize, E>,
) -> Result<(), StageError> {
    let result = (|| {
        if storage.is_empty() {
            return Err(StageError::Empty);
        }
        let mut filled = 0;
        while filled < storage.len() {
            let remaining = &mut storage[filled..];
            let n = read(remaining).map_err(|_| StageError::Read)?;
            if n == 0 {
                return Err(StageError::Truncated);
            }
            if n > remaining.len() {
                return Err(StageError::Read);
            }
            filled += n;
        }
        match read(&mut [0]).map_err(|_| StageError::Read)? {
            0 => Ok(()),
            1 => Err(StageError::Oversized),
            _ => Err(StageError::Read),
        }
    })();
    if result.is_err() {
        storage.fill(0);
    }
    result
}

/// Development profile for the AX210 Ty/Gf combination only. Product branding
/// alone does not establish that the probed device matches this profile.
pub const AX210_TY_GF_UCODE: &str = "iwlwifi-ty-a0-gf-a0-89.ucode";
pub const AX210_TY_GF_PNVM: &str = "iwlwifi-ty-a0-gf-a0.pnvm";
pub const AX210_TY_GF_UCODE_LEN: usize = 1_678_816;
pub const AX210_TY_GF_PNVM_LEN: usize = 55_020;

/// Check buffer lengths for the reviewed upstream revision. This does not
/// authenticate the images or identify the hardware.
pub fn ax210_ty_gf_candidate_lengths(ucode_len: usize, pnvm_len: usize) -> bool {
    ucode_len == AX210_TY_GF_UCODE_LEN && pnvm_len == AX210_TY_GF_PNVM_LEN
}

/// File identity only, not a substitute for matching the probed hardware or
/// checking Intel's image format. Use SHA-256 from a trusted library.
pub fn ax210_ty_gf_candidate_matches(
    ucode: &[u8],
    pnvm: &[u8],
    sha256: impl Fn(&[u8]) -> [u8; 32],
) -> bool {
    const UCODE: &[u8; 64] = b"0dbdd040e9a74be912d338e20931bba5f8389dfbab5d000c7afa276119034f2c";
    const PNVM: &[u8; 64] = b"451eb38de69ca99c8e18e7618c83d1f2a2c3351db390b1687916f5b2f9479192";
    ax210_ty_gf_candidate_lengths(ucode.len(), pnvm.len())
        && matches_hex(sha256(ucode), UCODE)
        && matches_hex(sha256(pnvm), PNVM)
}

fn matches_hex(digest: [u8; 32], expected: &[u8; 64]) -> bool {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    digest.iter().zip(expected.chunks_exact(2)).all(|(&byte, pair)| {
        pair[0] == HEX[usize::from(byte >> 4)] && pair[1] == HEX[usize::from(byte & 15)]
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ax210StageError {
    Microcode(StageError),
    Pnvm(StageError),
    UnverifiedPair,
}

/// Both images were fully read and passed the caller's trusted profile check.
/// The transport still owns reset, boot sequencing, and hardware validation.
pub struct VerifiedAx210Images<'a> {
    microcode: &'a [u8],
    pnvm: &'a [u8],
}

impl<'a> VerifiedAx210Images<'a> {
    pub fn arrays(&self) -> (&'a [u8], &'a [u8]) {
        (self.microcode, self.pnvm)
    }
}

/// Populate two distinct, bounded caller buffers. The driver supplies expected
/// lengths from its reviewed profile, not from an untrusted file. The mandatory
/// validator must check both images, including profile compatibility, against
/// that trusted profile. No device action is performed by this interface.
pub fn stage_ax210_pair<'a, E>(
    microcode: &'a mut [u8],
    pnvm: &'a mut [u8],
    read_microcode: impl FnMut(&mut [u8]) -> Result<usize, E>,
    read_pnvm: impl FnMut(&mut [u8]) -> Result<usize, E>,
    validate_pair: impl FnOnce(&[u8], &[u8]) -> bool,
) -> Result<VerifiedAx210Images<'a>, Ax210StageError> {
    let status = stage_exact(microcode, read_microcode)
        .map_err(Ax210StageError::Microcode)
        .and_then(|()| stage_exact(pnvm, read_pnvm).map_err(Ax210StageError::Pnvm))
        .and_then(|()| {
            if validate_pair(microcode, pnvm) {
                Ok(())
            } else {
                Err(Ax210StageError::UnverifiedPair)
            }
        });
    if let Err(error) = status {
        microcode.fill(0);
        pnvm.fill(0);
        return Err(error);
    }
    Ok(VerifiedAx210Images { microcode, pnvm })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stage(source: &[u8], output: &mut [u8]) -> Result<(), StageError> {
        let mut cursor = 0;
        stage_exact(output, |buf| {
            let n = buf.len().min(source.len() - cursor).min(2);
            buf[..n].copy_from_slice(&source[cursor..cursor + n]);
            cursor += n;
            Ok::<_, ()>(n)
        })
    }

    #[test]
    fn short_reads_preserve_exact_bytes() {
        let mut output = [0; 5];
        assert_eq!(stage(b"abcde", &mut output), Ok(()));
        assert_eq!(&output, b"abcde");
    }

    #[test]
    fn malformed_lengths_clear_storage() {
        let mut output = [255; 4];
        assert_eq!(stage(b"abc", &mut output), Err(StageError::Truncated));
        assert_eq!(output, [0; 4]);
        assert_eq!(stage(b"abcde", &mut output), Err(StageError::Oversized));
        assert_eq!(output, [0; 4]);
        assert_eq!(stage(b"", &mut []), Err(StageError::Empty));
    }

    #[test]
    fn backend_error_or_invalid_count_clears_storage() {
        let mut output = [255; 4];
        let result = stage_exact(&mut output, |_| Err::<usize, _>(()));
        assert_eq!(result, Err(StageError::Read));
        assert_eq!(output, [0; 4]);
        output.fill(255);
        let result = stage_exact(&mut output, |buf| Ok::<_, ()>(buf.len() + 1));
        assert_eq!(result, Err(StageError::Read));
        assert_eq!(output, [0; 4]);
    }

    fn source<'a>(mut data: &'a [u8]) -> impl FnMut(&mut [u8]) -> Result<usize, ()> + 'a {
        move |output| {
            let n = output.len().min(data.len());
            output[..n].copy_from_slice(&data[..n]);
            data = &data[n..];
            Ok(n)
        }
    }

    #[test]
    fn ax210_pair_never_exposes_unverified_images() {
        let mut ucode = [0; 3];
        let mut pnvm = [0; 4];
        let result = stage_ax210_pair(&mut ucode, &mut pnvm, source(b"abc"), source(b"xyz"),
            |_, _| panic!("must not validate an incomplete pair"));
        assert!(matches!(result, Err(Ax210StageError::Pnvm(StageError::Truncated))));
        assert_eq!(ucode, [0; 3]);
        assert_eq!(pnvm, [0; 4]);
        let result = stage_ax210_pair(&mut ucode, &mut pnvm, source(b"abc"), source(b"wxyz"),
            |_, _| false);
        assert!(matches!(result, Err(Ax210StageError::UnverifiedPair)));
        assert_eq!(ucode, [0; 3]);
        assert_eq!(pnvm, [0; 4]);
        let result = stage_ax210_pair(&mut ucode, &mut pnvm, source(b"abc"), source(b"wxyz"),
            |u, p| u == b"abc" && p == b"wxyz").unwrap();
        assert_eq!(result.arrays(), (&b"abc"[..], &b"wxyz"[..]));
    }

    #[test]
    fn ax210_pinned_lengths_reject_wrong_or_excessive_sizes() {
        assert!(ax210_ty_gf_candidate_lengths(1_678_816, 55_020));
        assert!(!ax210_ty_gf_candidate_lengths(1_678_815, 55_020));
        assert!(!ax210_ty_gf_candidate_lengths(1_678_816, 55_021));
        assert!(!ax210_ty_gf_candidate_lengths(usize::MAX, usize::MAX));
    }

    #[test]
    fn ax210_identity_fails_closed() {
        assert!(matches_hex([0xab; 32], b"abababababababababababababababababababababababababababababababab"));
        assert!(!ax210_ty_gf_candidate_matches(b"a", b"b", |_| panic!("reject length first")));
        let ucode = std::vec![0; AX210_TY_GF_UCODE_LEN];
        let pnvm = std::vec![0; AX210_TY_GF_PNVM_LEN];
        assert!(!ax210_ty_gf_candidate_matches(&ucode, &pnvm, |_| [0; 32]));
    }
}
