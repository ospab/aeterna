# Disks

How to see disks, make partitions, format them and use them.

Only an administrator changes disks. A user may look: `lsblk`, `mount`, `parted <disk>`,
`fdisk -l`.

## A new disk in four commands

```
# lsblk
# parted /dev/sdb mklabel gpt
# parted /dev/sdb mkpart data
# mkfs /dev/sdb1
# mount /dev/sdb1 /mnt/data
```

`/dev/` can be left out: `mount sdb1`. Without a directory the place is `/mnt/<name>`, here
`/mnt/sdb1`. Before you remove the disk: `umount /mnt/data`.

## Which disks are supported

| Connection | Name |
|---|---|
| SATA (AHCI) | `sda`, `sdb`, ... |
| IDE | `hda`, `hdb`, ... |
| virtio | `vda`, `vdb`, ... |
| NVMe (the first controller) | `nvme0n1`; sectors of 512 or 4096 bytes |
| USB sticks and disks | not supported yet |

Partitions are `sda1`, `nvme0n1p1` and so on. The number is the entry in the partition table. It
does not change when another partition is removed.

## Which filesystems are supported

| Filesystem | Read | Write | Make | For |
|---|---|---|---|---|
| AeternaFS | yes | yes | `mkfs` | ospab.os. Survives a power cut without a repair |
| FAT32, FAT16 | yes | yes | `mkfs -t fat32`, `mkfs -t fat16` | disks that Windows, Linux and cameras use too |
| FAT12 | yes | yes | no | old small disks |
| NTFS, exFAT, ext4 | no | no | no | |

Limits of FAT:

- A file is at most 4 GiB. A name keeps its case, but `a.txt` and `A.TXT` are the same file.
- There are no owners and no rights.
- A power cut during a write can leave lost clusters. `fsck.vfat` on Linux or `chkdsk` on Windows
  repairs them. `umount` or `shutdown` before you pull the plug avoids it.

## Commands

### lsblk

Lists disks and partitions: size, contents, name, and where they are mounted.

### parted

| Command | What it does |
|---|---|
| `parted` | all disks, their partitions and free space |
| `parted <disk>` | one disk |
| `parted <disk> mklabel gpt` | new, empty partition table |
| `parted <disk> mkpart <name>` | partition in the whole largest free space |
| `parted <disk> mkpart <name> <size>` | partition of this size there |
| `parted <disk> mkpart <name> <start> <end>` | partition at this place |
| `parted <disk> name <number> <name>` | rename |
| `parted <disk> rm <number>` | remove |

Sizes are `500M`, `20G`, `1T`, `50%`. A number alone is MiB. Partitions start at whole MiB.

MBR tables are read. Changes are possible only in a GPT. `parted` cannot resize a partition.

Names that start with `AETERNA` are reserved: the system finds its own partition by this name.

### mkfs

```
mkfs [-t aeternafs|fat32|fat16|fat] <partition> [label]
```

Without `-t` the filesystem is AeternaFS. `fat` chooses FAT16 or FAT32 by size.

### mount and umount

```
mount
mount [-r] <partition> [directory]
umount <directory or partition>
```

`mount` alone shows what is mounted. `-r` mounts for reading only. The directory is created if it
does not exist. A disk that has a filesystem and no partitions can be mounted by the name of the
disk.

`umount` refuses while a program has a file open there or while you are in the directory. It names
the reason.

Mounts are not remembered. After a restart, mount again.

### df, fsck, snap

`df` shows the free space of everything mounted. `fsck` and `snap` work with the volume of `/`
only; see [AeternaFS](aeternafs.md).

## What protects your data

- `mklabel`, `rm` and `mkfs` stop if there is something on the disk. They say what would be lost and
  which command goes on (`--yes`).
- They never touch a mounted partition or the one that holds the running system.
- The partition table is written twice, the backup first, and read back.
- Changes on a mounted disk are written every few seconds, by `sync`, by `umount` and before
  `reboot` and `shutdown`.
- `install` refuses to run while other volumes are mounted.

## For developers

| Path | What |
|---|---|
| `drivers/parttab.rs` | Partition tables: reads MBR and GPT, changes GPT. All addresses are in 512-byte sectors, also on 4K disks |
| `fs/fat/` | Crate `oos-fat`: FAT12/16/32 without the kernel. `tests/model.rs` compares it with a model |
| `vfs/volumes.rs` | What is mounted; guards against double use |
| `src/userspace/axon/disk_tools.rs` | The commands |

Test of the FAT crate (from a directory outside the repository, so that the kernel target is not
used):

```
FAT_OUT=/tmp/fat cargo test --manifest-path <repository>/fs/fat/Cargo.toml
fsck.vfat -n /tmp/fat/fat32.img
```
