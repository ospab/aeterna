// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab

//! Pack pinned hello-tmt source as one synthetic package and verify it inside
//! a new regular-file AeternaFS image. No package is run or installed on a disk.

use super::{le32, meta_field, pack_tmt, read_tmt, TMT_HEADER_SIZE};
use aeternafs::{dev::host::FileDevice, BlockDevice, Fs, BLOCK_SIZE};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const NAME: &str = "hello-tmt-image-qa";
const VERSION: &str = "0.1.0";
const RECEIPT: &str = "/var/lib/tomato/local/hello-tmt-image-qa";
const DESCRIPTION: &str = "Synthetic hello-tmt source fixture for AeternaFS image QA";
const MIN_FORMAT_BLOCKS: u64 = 128; // Fs::mkfs floor
const DATA_RESERVE: u64 = 64; // AeternaFS data allocator reserve
const SOURCE: &[u8] = include_bytes!("../../../apps/hello-tmt/src/main.rs");
const LICENSE: &[u8] = include_bytes!("../../../LICENSE");

struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> io::Result<Self> {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let p = std::env::temp_dir().join(format!("aeterna-image-qa-{}-{nonce}", std::process::id()));
        fs::create_dir(&p)?;
        Ok(Self(p))
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("roundtrip.img"));
        let _ = fs::remove_dir(&self.0);
    }
}

fn parents(fs: &mut Fs<FileDevice>, path: &str) -> aeternafs::Result<()> {
    for (i, _) in path.match_indices('/').skip(1) {
        let parent = &path[..i];
        match fs.resolve(parent) {
            Ok(ino) if fs.stat(ino)?.is_dir() => {},
            Ok(_) => return Err(aeternafs::Error::NotDir),
            Err(aeternafs::Error::NotFound) => { fs.mkdir_path(parent, 0o755)?; },
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// A pre-check for the QA image, not a general fit guarantee.
fn minimum_blocks(files: &[(&str, &[u8])]) -> u64 {
    let data = files.iter().map(|(_, bytes)| (bytes.len() as u64).div_ceil(BLOCK_SIZE as u64))
        .try_fold(0u64, u64::checked_add).unwrap();
    // At least the two superblock slots, one tree block and the data reserve.
    MIN_FORMAT_BLOCKS.max(data.checked_add(DATA_RESERVE + 3).unwrap())
}

fn write_new_image(path: &Path, blocks: u64, files: &[(&str, &[u8])]) -> Result<(), String> {
    if blocks < minimum_blocks(files) {
        return Err("image rejected before creation: insufficient blocks".into());
    }
    let len = blocks.checked_mul(BLOCK_SIZE as u64).ok_or("image length overflow")?;
    let file = OpenOptions::new().read(true).write(true).create_new(true).open(path)
        .map_err(|e| e.to_string())?;
    if !file.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("expected a new regular file".into());
    }
    file.set_len(len).map_err(|e| e.to_string())?;
    let dev = Fs::mkfs(FileDevice::new(file, 0, len), "IMAGE-QA", 0).map_err(|e| e.to_string())?;
    let mut fs = Fs::mount(dev).map_err(|e| e.to_string())?;
    for (path, data) in files {
        parents(&mut fs, path).map_err(|e| e.to_string())?;
        fs.write_file(path, data).map_err(|e| e.to_string())?;
    }
    fs.commit().map_err(|e| e.to_string())?;
    fs.device().flush().map_err(|e| format!("final device flush: {e:?}"))?;
    Ok(())
}

#[test]
fn synthetic_hello_tmt_roundtrips_in_new_regular_image() {
    let sources = vec![
        ("/usr/share/hello-tmt-image-qa/main.rs".to_owned(), SOURCE.to_vec()),
        ("/usr/share/licenses/hello-tmt-image-qa/LICENSE".to_owned(), LICENSE.to_vec()),
    ];
    let blob = pack_tmt(NAME, VERSION, 1, &[("description", DESCRIPTION.into())], &sources).unwrap();
    let info = read_tmt(&blob).unwrap(); // verifies the normal TMT checksum and framing
    assert_eq!((info.name.as_str(), info.version.as_str(), info.arch), (NAME, VERSION, 1));
    assert_eq!(meta_field(&info.meta, "description"), DESCRIPTION);
    let mut receipt = format!("name={NAME}\nversion={VERSION}\ninstalled_from=/packages/{NAME}-{VERSION}.tmt\ndescription={DESCRIPTION}\n");
    let mut files = Vec::new();
    let mut off = TMT_HEADER_SIZE + le32(&blob, 116);
    assert_eq!(info.files.len(), sources.len());
    for ((path, bytes), (expected_path, expected_bytes)) in info.files.iter().zip(&sources) {
        assert_eq!(path, expected_path);
        off += 4 + path.len() + 4; // checked by read_tmt above for this locally produced blob
        let actual = &blob[off..off + bytes];
        assert_eq!(actual, expected_bytes.as_slice());
        off += bytes;
        receipt.push_str(&format!("file={path}\n"));
        files.push((path.as_str(), actual));
    }
    assert_eq!(off, blob.len());
    files.push((RECEIPT, receipt.as_bytes()));

    let dir = Sandbox::new().unwrap();
    let image = dir.0.join("roundtrip.img");
    let minimum = minimum_blocks(&files);
    assert_eq!(write_new_image(&image, minimum - 1, &files).unwrap_err(),
               "image rejected before creation: insufficient blocks");
    assert!(!image.exists(), "preflight must not create an image");
    let blocks = 512;
    write_new_image(&image, blocks, &files).unwrap();

    let len = blocks * BLOCK_SIZE as u64;
    let file = File::open(&image).unwrap(); // independent, read-only reopen
    assert_eq!(file.metadata().unwrap().len(), len);
    let mut fs = Fs::mount(FileDevice::new(file, 0, len)).unwrap();
    assert_eq!(fs.generation(), 2);
    assert_eq!(fs.label(), "IMAGE-QA");
    for (path, expected) in files {
        assert_eq!(fs.read_file(path).unwrap(), expected);
        for (i, _) in path.match_indices('/').skip(1) {
            let parent = fs.resolve(&path[..i]).unwrap();
            assert!(fs.stat(parent).unwrap().is_dir());
        }
    }
    let report = fs.fsck(true).unwrap();
    assert!(report.is_ok(), "AeternaFS deep verification failed: {report:?}");
    assert_eq!(report.files, 3);
    println!("PASS: two synthetic TMT files and one receipt match after flush/reopen; deep fsck clean.");
}
