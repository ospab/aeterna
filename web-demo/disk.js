const sectorSize = 512;
const entryCount = 128;
const entrySize = 128;
const tableSectors = entryCount * entrySize / sectorSize;
const diskSize = 128 * 1024 * 1024;
const earlyDiskSize = 32 * 1024 * 1024;
const rootType = [0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47,
    0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4];

function crc32(bytes) {
    let crc = -1;
    for (const byte of bytes) {
        crc ^= byte;
        for (let bit = 0; bit < 8; bit++) {
            crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
        }
    }
    return (crc ^ -1) >>> 0;
}

// A live boot formats the named GPT partition as AeternaFS.
export function blankDisk() {
    const disk = new Uint8Array(diskSize);
    const last = disk.byteLength / sectorSize - 1;
    const lastUsable = last - tableSectors - 1;
    const mbr = new DataView(disk.buffer, 0, sectorSize);
    mbr.setUint8(446 + 4, 0xee);
    mbr.setUint32(446 + 8, 1, true);
    mbr.setUint32(446 + 12, last, true);
    mbr.setUint16(510, 0xaa55, true);

    const entries = new Uint8Array(entryCount * entrySize);
    const entry = new DataView(entries.buffer);
    entries.set(rootType);
    entries.set(crypto.getRandomValues(new Uint8Array(16)), 16);
    entry.setBigUint64(32, 2048n, true);
    entry.setBigUint64(40, BigInt(lastUsable), true);
    for (const [i, char] of [..."AETERNA"].entries()) {
        entry.setUint16(56 + i * 2, char.charCodeAt(0), true);
    }
    const diskId = crypto.getRandomValues(new Uint8Array(16));
    const entriesCrc = crc32(entries);
    for (const [here, other, table] of [[1, last, 2], [last, 1, last - tableSectors]]) {
        disk.set(entries, table * sectorSize);
        const offset = here * sectorSize;
        const header = new DataView(disk.buffer, offset, sectorSize);
        disk.set(new TextEncoder().encode("EFI PART"), offset);
        header.setUint32(8, 0x10000, true);
        header.setUint32(12, 92, true);
        header.setBigUint64(24, BigInt(here), true);
        header.setBigUint64(32, BigInt(other), true);
        header.setBigUint64(40, BigInt(tableSectors + 2), true);
        header.setBigUint64(48, BigInt(lastUsable), true);
        disk.set(diskId, offset + 56);
        header.setBigUint64(72, BigInt(table), true);
        header.setUint32(80, entryCount, true);
        header.setUint32(84, entrySize, true);
        header.setUint32(88, entriesCrc, true);
        header.setUint32(16, crc32(disk.subarray(offset, offset + 92)), true);
    }
    return disk;
}

export async function openDisk() {
    const db = await new Promise((resolve, reject) => {
        const request = indexedDB.open("aeterna-web", 1);
        request.onupgradeneeded = () => request.result.createObjectStore("disks");
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
        request.onblocked = () => reject(new Error("Browser storage is busy"));
    });
    const read = db.transaction("disks").objectStore("disks").get("root-v1");
    const stored = await new Promise((resolve, reject) => {
        read.onsuccess = () => resolve(read.result);
        read.onerror = () => reject(read.error);
    });
    if (stored !== undefined && (!(stored instanceof Uint8Array)
        || ![diskSize, earlyDiskSize].includes(stored.byteLength))) {
        throw new Error("The saved disk has an unexpected format");
    }
    return {
        bytes: stored ?? blankDisk(),
        restored: stored !== undefined,
        save(bytes) {
            return new Promise((resolve, reject) => {
                const tx = db.transaction("disks", "readwrite");
                tx.oncomplete = resolve;
                tx.onabort = () => reject(tx.error ?? new Error("Disk save was cancelled"));
                tx.objectStore("disks").put(bytes, "root-v1");
            });
        },
    };
}
