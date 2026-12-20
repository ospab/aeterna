import { spawn } from "node:child_process";
import { createServer } from "node:net";
import { WebSocketServer, createWebSocketStream } from "ws";

export function attachNetwork(server, qemu, origin) {
    const sockets = new WebSocketServer({ noServer: true, maxPayload: 1 << 20 });
    let active = false;
    server.on("upgrade", (request, socket, head) => {
        const protocols = request.headers["sec-websocket-protocol"]?.split(",").map((p) => p.trim());
        if (request.url !== "/guest-network" || request.headers.origin !== origin
            || request.headers.host !== new URL(origin).host || !protocols?.includes("binary") || active) {
            socket.end("HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
            return;
        }
        sockets.handleUpgrade(request, socket, head, (client) => {
            active = true;
            const stream = createWebSocketStream(client);
            let relay;
            let backend;
            let stopped = false;
            const listener = createServer((connection) => {
                if (relay || stopped) {
                    connection.destroy();
                    return;
                }
                relay = connection;
                listener.close();
                clearTimeout(timeout);
                relay.on("error", stop);
                relay.on("close", stop);
                stream.pipe(relay).pipe(stream);
            });
            const timeout = setTimeout(() => stop(new Error("QEMU network relay timed out")), 10000);
            function stop(error) {
                if (stopped) return;
                stopped = true;
                active = false;
                clearTimeout(timeout);
                if (error instanceof Error) console.error("Guest network:", error.message);
                stream.destroy();
                relay?.destroy();
                if (listener.listening) listener.close();
                backend?.kill();
            }
            stream.on("close", stop);
            stream.on("error", stop);
            client.on("close", () => stop());
            client.on("error", stop);
            listener.on("error", stop);
            listener.listen(0, "127.0.0.1", () => {
                if (stopped) {
                    listener.close();
                    return;
                }
                backend = spawn(qemu, [
                    "-machine", "none", "-display", "none", "-nodefaults",
                    "-monitor", "none", "-serial", "none",
                    "-netdev", "user,id=nat,ipv6=off",
                    "-netdev", `socket,id=link,connect=127.0.0.1:${listener.address().port}`,
                    "-netdev", "hubport,id=nat_port,hubid=0,netdev=nat",
                    "-netdev", "hubport,id=link_port,hubid=0,netdev=link",
                ], { windowsHide: true, stdio: ["ignore", "ignore", "pipe"] });
                backend.stderr.on("data", (chunk) => process.stderr.write(chunk));
                backend.on("error", stop);
                backend.on("exit", () => stop());
            });
        });
    });
}
