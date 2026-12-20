# AETERNA in the browser

This local demo boots the x86-64 release ISO in QEMU Wasm. The Node.js server listens on `127.0.0.1` and supplies the headers required by `SharedArrayBuffer`.

Use Node.js, a release ISO, and the four files in `public/emulator` from the [QEMU Wasm build](https://github.com/mojomast/templeossy/tree/0463da9ef72b93cafb7a248f68117b4688cce5f6/public/emulator):

- `load.js`
- `qemu-system-x86_64.js`
- `qemu-system-x86_64.wasm`
- `qemu-system-x86_64.data`

Keep the runtime and ISO outside the repository. Start the server from the project root with paths to those files.

```powershell
node web-demo/server.mjs D:/oos-scratch/aeterna-web-runtime D:/oos-scratch/aeterna-v1.1.0-artifact/ospab-os-v1.1.0.iso
```

Open [the local demo](http://127.0.0.1:8064/) and click **Load ISO**. Click the display for physical keyboard input. Use **Capture mouse** for relative mouse input and press Esc to release it. **Fullscreen** keeps the toolbar visible. To send a key or a host-reserved shortcut, select a key, check the modifiers and click **Send**.

The VM boots under BIOS with one CPU and 256 MiB of guest RAM. A new virtual disk is 128 MiB. The browser keeps an existing disk at its original size. The demo saves changes to the virtual disk periodically. To save immediately, run `sync` in AETERNA, click **Save disk**, and wait for confirmation. **Restart** asks for confirmation and saves the disk before reloading. The browser also prompts when leaving an active VM if it supports the unload dialog. A new boot restores committed files and settings from the disk. Open processes and RAM state are lost when the page closes. Use the same browser profile and URL to reuse the disk.

## Networking

Install the pinned WebSocket dependency and pass a native QEMU executable with user-mode networking support as the third argument.

```powershell
npm --prefix web-demo ci --ignore-scripts
node web-demo/server.mjs D:/oos-scratch/aeterna-web-runtime D:/oos-scratch/aeterna-v1.1.0-artifact/ospab-os-v1.1.0.iso D:/Toolz/qemu/qemu-system-x86_64.exe
```

In AETERNA, use `ip addr`, `nslookup example.com` and `curl https://example.com` to check the connection. The guest uses an Intel E1000 adapter. Ethernet frames travel over a same-origin WebSocket to a local QEMU process that provides DHCP, DNS and IPv4 NAT. The bridge listens on loopback and accepts one session. Omit the third argument to run offline.

## Public deployment

The static deployment runs the VM in the visitor's browser. The web server serves the page, the emulator, and the ISO. Guest networking is disabled on this deployment. The local NAT relay is intended for a trusted local session.

Copy the contents of the archive's `site/` directory to `/var/www/oos-demo/`. The release image goes at `/var/www/oos-demo/aeterna.iso` and the four emulator files go in `/var/www/oos-demo/emulator/`. The QEMU build and its source are linked above.

Point `os.ospab.org` to the web server and enable [the nginx virtual host](deploy/os.ospab.org.conf). Verify the configuration with `nginx -t`, reload nginx, and provision HTTPS with `certbot --nginx -d os.ospab.org`. On the HTTPS endpoint, verify both cross-origin isolation headers and the `application/wasm` content type for `/emulator/qemu-system-x86_64.wasm`.
