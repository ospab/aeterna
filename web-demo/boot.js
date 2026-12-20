import { setupInput } from "./input.js";
import { openDisk } from "./disk.js";

const start = document.querySelector("#start");
const status = document.querySelector("#status");
const screen = document.querySelector("#screen");
const log = document.querySelector("#log");
const saveButton = document.querySelector("#save-disk");
const restart = document.querySelector("#restart");
const restartDialog = document.querySelector("#restart-dialog");
const restartError = document.querySelector("#restart-error");
const diskStatus = document.querySelector("#disk-status");
const networkStatus = document.querySelector("#network-status");
const context = screen.getContext("2d");
const diskPath = "/aeterna-disk.raw";
let refresh;
let serialRefresh;
let diskRefresh;
let startupTimeout;
let frame;
let displayReady = false;
let firstFrame = true;
let logLength = 0;
let disk;
let diskMtime;
let saving;

setupInput({
    screen,
    viewer: document.querySelector("#viewer"),
    getModule: () => globalThis.Module,
    isReady: () => displayReady,
});

function warnBeforeLeaving(event) {
    event.preventDefault();
    event.returnValue = true;
}

function claimSession() {
    if (!navigator.locks) return Promise.reject(new Error("This browser does not support a shared disk lock"));
    return new Promise((resolve, reject) => {
        navigator.locks.request("aeterna-disk-v1", { ifAvailable: true }, (lock) => {
            if (!lock) return reject(new Error("AETERNA is already open in another tab"));
            resolve();
            return new Promise(() => {}); // The document owns the lock until it closes.
        }).catch(reject);
    });
}

function saveDisk(force = false) {
    if (saving || !disk || !displayReady) return saving;
    const fs = globalThis.Module.FS;
    const mtime = fs.stat(diskPath).mtime.getTime();
    if (mtime === diskMtime && !force) return;
    diskStatus.textContent = "Saving disk…";
    saveButton.disabled = true;
    saving = Promise.resolve().then(() => disk.save(fs.readFile(diskPath)))
        .then(() => {
            diskMtime = mtime;
            diskStatus.textContent = "Disk saved in this browser.";
            return true;
        })
        .catch((error) => {
            diskStatus.textContent = `Disk save failed: ${error.message}`;
            appendLog(error);
            return false;
        })
        .finally(() => {
            saving = null;
            saveButton.disabled = !displayReady;
        });
    return saving;
}

saveButton.addEventListener("click", () => saveDisk(true));
restart.addEventListener("click", () => {
    restartError.textContent = "";
    restartDialog.showModal();
});
restartDialog.querySelector("form").addEventListener("submit", async (event) => {
    if (event.submitter?.value !== "restart") return;
    event.preventDefault();
    event.submitter.disabled = true;
    restartError.textContent = "Saving disk…";
    if (saving) await saving;
    if (await saveDisk(true)) {
        window.removeEventListener("beforeunload", warnBeforeLeaving);
        location.reload();
    } else {
        restartError.textContent = diskStatus.textContent;
        event.submitter.disabled = false;
    }
});
document.addEventListener("visibilitychange", () => {
    if (document.hidden) saveDisk();
});

function appendLog(text) {
    log.textContent = (log.textContent + text + "\n").slice(-18000);
}

function fail(error) {
    clearTimeout(startupTimeout);
    clearInterval(refresh);
    clearInterval(serialRefresh);
    clearInterval(diskRefresh);
    displayReady = false;
    saveButton.disabled = true;
    restart.disabled = true;
    window.removeEventListener("beforeunload", warnBeforeLeaving);
    status.textContent = `Startup failed: ${error}. Reload the page to try again.`;
    appendLog(error);
}

window.addEventListener("error", (event) => {
    if (start.disabled && event.filename?.startsWith(location.origin + "/emulator/")) {
        fail(event.message);
    }
});

function loadScript(path) {
    return new Promise((resolve, reject) => {
        const script = document.createElement("script");
        script.src = path;
        script.onload = resolve;
        script.onerror = () => reject(new Error(`Could not load ${path}`));
        document.head.append(script);
    });
}

function draw(module) {
    if (!displayReady) {
        displayReady = [1, -1].includes(module._qemu_setup_display());
        if (!displayReady) return;
    }
    if (!module._qemu_display_check_dirty()) return;
    const width = module._qemu_display_width();
    const height = module._qemu_display_height();
    const stride = module._qemu_display_stride();
    const pointer = module._qemu_display_data() >>> 0;
    const memory = module.wasmMemory?.buffer ?? globalThis.wasmMemory?.buffer
        ?? module.HEAPU8?.buffer ?? globalThis.HEAPU8?.buffer;
    if (!memory || !pointer || width <= 0 || height <= 0 || stride < width * 4
        || pointer + stride * height > memory.byteLength) return;
    const pixels = new Uint8Array(memory, pointer, stride * height);
    if (!frame || frame.width !== width || frame.height !== height) {
        screen.width = width;
        screen.height = height;
        frame = context.createImageData(width, height);
    }
    for (let y = 0, dest = 0; y < height; y++) {
        for (let x = 0, src = y * stride; x < width; x++, src += 4, dest += 4) {
            frame.data[dest] = pixels[src + 2];
            frame.data[dest + 1] = pixels[src + 1];
            frame.data[dest + 2] = pixels[src];
            frame.data[dest + 3] = 255;
        }
    }
    context.putImageData(frame, 0, 0);
    if (firstFrame) {
        firstFrame = false;
        clearTimeout(startupTimeout);
        status.textContent = "Click the display for keyboard input.";
        saveButton.disabled = false;
        restart.disabled = false;
        diskRefresh = setInterval(() => saveDisk(), 5000);
    }
}

function readSerial(module) {
    if (!module.FS.analyzePath("/aeterna.log").exists) return;
    const serial = module.FS.readFile("/aeterna.log", { encoding: "utf8" });
    if (serial.length > logLength) {
        appendLog(serial.slice(logLength));
        logLength = serial.length;
    }
}

start.addEventListener("click", async () => {
    start.disabled = true;
    window.addEventListener("beforeunload", warnBeforeLeaving);
    try {
        if (!crossOriginIsolated || !context) throw new Error("Cross-origin isolation and Canvas 2D are required");
        status.textContent = "Opening the virtual disk…";
        await claimSession();
        disk = await openDisk();
        diskStatus.textContent = disk.restored ? "Saved disk loaded." : "New browser disk.";
        status.textContent = "Reading the ISO…";
        const image = await fetch("/aeterna.iso");
        if (!image.ok) throw new Error(`ISO unavailable (HTTP ${image.status})`);
        const bytes = new Uint8Array(await image.arrayBuffer());
        const config = await fetch("/network-config.json");
        const network = config.ok && (await config.json()).available;
        const nic = network
            ? ["-netdev", "socket,id=web,connect=127.0.0.1:8064", "-device", "e1000,netdev=web,romfile="]
            : ["-nic", "none"];
        networkStatus.textContent = network ? "Network: connecting…" : "Network: offline";
        status.textContent = "Loading QEMU Wasm…";
        startupTimeout = setTimeout(() => fail("QEMU did not draw a frame within 120 seconds"), 120_000);
        globalThis.Module = {
            arguments: [
                "-machine", "pc", "-cpu", "qemu64", "-m", "256M", "-smp", "1",
                "-vga", "std", "-display", "none", ...nic, "-boot", "d",
                "-drive", `file=${diskPath},if=ide,index=0,format=raw,cache=writethrough`,
                "-cdrom", "/aeterna.iso", "-serial", "file:/aeterna.log", "-no-reboot", "-L", "/pack",
            ],
            websocket: {
                url: new URL("/guest-network", location.href).href.replace(/^http/, "ws"),
                subprotocol: "binary",
            },
            locateFile: (name) => "/emulator/" + name,
            mainScriptUrlOrBlob: "/emulator/qemu-system-x86_64.js",
            pty: {
                readable: false, writable: false, read: () => "",
                onReadable() {}, onSignal() {}, write() {}, kill() {}, resize() {},
            },
            print: appendLog,
            printErr: appendLog,
            onAbort: fail,
            preRun: [() => {
                const fs = globalThis.Module.FS;
                fs.writeFile("/aeterna.iso", bytes);
                fs.writeFile(diskPath, disk.bytes);
                disk.bytes = null;
                diskMtime = fs.stat(diskPath).mtime.getTime();
            }],
            onRuntimeInitialized() {
                status.textContent = "Waiting for the first frame…";
                if (network) {
                    globalThis.Module.websocket.on("open", () => { networkStatus.textContent = "Network: link connected"; });
                    globalThis.Module.websocket.on("close", () => { networkStatus.textContent = "Network: link closed"; });
                    globalThis.Module.websocket.on("error", () => { networkStatus.textContent = "Network: link failed"; });
                }
                refresh = setInterval(() => {
                    try { draw(globalThis.Module); }
                    catch (error) { fail(error); }
                }, 50);
                serialRefresh = setInterval(() => {
                    try { readSerial(globalThis.Module); }
                    catch (error) { appendLog(error); }
                }, 1000);
            },
        };
        await loadScript("/emulator/load.js");
        await loadScript("/emulator/qemu-system-x86_64.js");
    } catch (error) {
        fail(error);
    }
});
