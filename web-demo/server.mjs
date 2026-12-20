import { createServer } from "node:http";
import { createReadStream } from "node:fs";
import { stat } from "node:fs/promises";
import { resolve, join } from "node:path";
import { fileURLToPath } from "node:url";

const [runtime, iso, qemu] = process.argv.slice(2);
if (!runtime || !iso) {
    console.error("Usage: node web-demo/server.mjs <QEMU Wasm directory> <ISO image> [native QEMU executable]");
    process.exit(1);
}

const root = fileURLToPath(new URL(".", import.meta.url));
const files = new Map([
    ["/", [join(root, "index.html"), "text/html; charset=utf-8"]],
    ["/boot.js", [join(root, "boot.js"), "text/javascript; charset=utf-8"]],
    ["/input.js", [join(root, "input.js"), "text/javascript; charset=utf-8"]],
    ["/disk.js", [join(root, "disk.js"), "text/javascript; charset=utf-8"]],
    ["/aeterna.iso", [resolve(iso), "application/octet-stream"]],
]);
for (const [file, type] of [
    ["load.js", "text/javascript"],
    ["qemu-system-x86_64.js", "text/javascript"],
    ["qemu-system-x86_64.data", "application/octet-stream"],
    ["qemu-system-x86_64.wasm", "application/wasm"],
]) {
    files.set("/emulator/" + file, [join(resolve(runtime), file), type]);
}
for (const [path] of files.values()) {
    if (!(await stat(path)).isFile()) throw new Error(`Expected a file at ${path}`);
}

const origin = "http://127.0.0.1:8064";
const server = createServer(async (req, res) => {
    res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
    res.setHeader("Cross-Origin-Embedder-Policy", "require-corp");
    res.setHeader("X-Content-Type-Options", "nosniff");
    if (req.method !== "GET" && req.method !== "HEAD") {
        return res.writeHead(405, { Allow: "GET, HEAD" }).end();
    }
    if (req.url === "/network-config.json") {
        const config = JSON.stringify({ available: !!qemu });
        res.writeHead(200, {
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(config),
            "Cache-Control": "no-store",
        });
        return res.end(req.method === "HEAD" ? undefined : config);
    }
    const file = files.get(req.url);
    if (!file) return res.writeHead(404).end();
    const [path, type] = file;
    try {
        res.writeHead(200, { "Content-Type": type, "Content-Length": (await stat(path)).size });
        if (req.method === "HEAD") return res.end();
        const stream = createReadStream(path);
        stream.on("error", () => res.destroy());
        res.on("close", () => stream.destroy());
        stream.pipe(res);
    } catch {
        if (res.headersSent) res.destroy();
        else res.writeHead(404).end();
    }
});
if (qemu) {
    const { attachNetwork } = await import("./network.mjs");
    attachNetwork(server, resolve(qemu), origin);
}
server.listen(8064, "127.0.0.1", () => console.log(origin));
