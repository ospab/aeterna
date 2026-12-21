# Surf verified transport

Surf's console and Desktop worker both use `/usr/bin/surf-verified-fetch`.
The helper uses native libcurl and Mbed TLS. It verifies the chain, peer
name and validity against `/etc/ssl/cert.pem`. It accepts HTTP and HTTPS,
re-verifies every HTTPS redirect and refuses an HTTPS-to-HTTP redirect.
It limits the response to 1 MiB and follows at most five redirects. An
error produces no response frame. There is no fallback to kernel HTTPS,
environment proxy configuration, runtime CA override or insecure option.

## Production packages

Build the native C SDK as documented in `docs/en/dev/c-programs.md`.
With the build toolchain, CMake and the host Tomato packer available:

```sh
bash ports/port.sh build surf-transport
```

The port framework checks the pinned upstream archives for Mbed TLS,
curl and the official Mozilla-derived CA bundle. Its outputs include the
`surf-transport` and `ca-certificates` packages. Mbed TLS is a build-only
dependency; the transfer worker is statically linked. Include both runtime
packages and the separately built `surf` package in a Surf-enabled ISO
and in the package repository. Include `desktop` for the graphical UI.
The generic app build cannot produce these C prerequisites by itself.
Retain the upstream notices staged in the packages.

The two programs request network access and read-only access to the
specific system CA file. This does not grant system writes or device
capabilities. A missing helper or trust store fails closed.

## Private regression test

Build the production packages above. Then, with the ISO script and
kernel/loader variables set for the selected kernel, point at the
**same** Surf and worker packages:

```sh
python3 apps/surf/transport/qemu-tls-test.py \
  /absolute/scratch/surf-fixture scripts/mkiso.sh /absolute/path/to/tmt \
  /absolute/packages/surf-0.4.2.tmt /absolute/packages/surf-transport-8.24.0-2.tmt
```

Set `AETERNA_QEMU`, `AETERNA_QEMU_FIRMWARE` and `CFG` for the fixture.
Add `--desktop /absolute/packages/desktop-0.4.6.tmt` to check the real
graphical Surf path, using Tesseract to verify the guest screen.
With a build that rejects undecodable compressed documents, also pass
`--gzip-regression` to check rendered gzip HTML and the visible error for
a body that expands beyond the 16-MiB decoded limit.
With the revision-2 worker and a Surf binary that supports `--fetch-style`,
add `--stylesheet-regression` to test same-origin HTTPS redirects, rejection
of an alternate port with a valid certificate, wrong MIME and oversized CSS,
and a long ordinary Content-Type carrying an enforcing CSP header. This flag
tests the transport command; it does not exercise browser layout.
The runner boots with no writable disk and can reach only its own
loopback servers through restricted QEMU forwarding. It checks ordinary
HTTP, HTTPS with the right trust and address, a wrong peer address, an
untrusted CA, an HTTP-to-HTTPS upgrade, refusal to downgrade, a redirect
loop and a response exceeding the one-MiB limit. It also
checks that rejected destinations receive no HTTP request. This does not
test public DNS, public CA reachability or browser JavaScript.

The ephemeral server keys live only in a temporary directory on the
host. The fixture CA package and ISO are **test-only** and must not be
released. Production images use only the upstream CA package above.
