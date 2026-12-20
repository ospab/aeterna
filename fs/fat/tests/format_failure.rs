use oos_fat::{format, Disk, Error, MakeKind};

struct FaultDisk {
    boot: [u8; 512],
    fail_metadata: bool,
}

impl Disk for FaultDisk {
    fn sectors(&self) -> u64 { 131_072 }
    fn read(&mut self, _: u64, _: &mut [u8]) -> bool { true }
    fn write(&mut self, sector: u64, data: &[u8]) -> bool {
        if self.fail_metadata && sector != 0 && data.len() == 512 && data.iter().any(|&b| b != 0) {
            self.fail_metadata = false;
            return false;
        }
        if sector == 0 { self.boot.copy_from_slice(&data[..512]); }
        true
    }
    fn flush(&mut self) -> bool { true }
}

#[test]
fn failed_metadata_write_does_not_publish_boot_sector() {
    for kind in [MakeKind::Fat16, MakeKind::Fat32] {
        let mut disk = FaultDisk { boot: [0; 512], fail_metadata: true };
        assert_eq!(format(&mut disk, kind, "TEST", 0, 0, (0, 0)), Err(Error::Io));
        assert_ne!(&disk.boot[510..512], &[0x55, 0xaa], "{kind:?}");
    }
}
