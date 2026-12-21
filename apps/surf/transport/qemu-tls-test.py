#!/usr/bin/env python3
"""Verify the exact packaged Surf worker in a disposable BIOS guest.

The caller supplies separately built Surf and surf-transport packages with
the production code, a host packer, and the mkiso script/boot artifact
variables. This script makes a separate fixture ISO; never release it.
"""
import argparse
import contextlib
import gzip
import http.server
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time


BODY = b"Verified Surf test body\n"
GUI_BODY = b"Verified native HTTPS page"
GZIP_BODY = b"Verified gzip HTTPS page"
ANCHOR_BODY = b"Server redirect destination"
STYLE_BODY = b"p { color: #174ca0; }"
LONG_CSP_TYPE = "text/html; charset=utf-8; ignored=" + "a" * (255 - len("text/html; charset=utf-8; ignored="))
TCP = ["good", "wrong", "unknown", "plain"]
TYPE = {
    " ": "spc", "-": "minus", "/": "slash", ".": "dot",
    ":": "shift-semicolon", ";": "semicolon", "$": "shift-4",
    "?": "shift-slash", "#": "shift-3", "\n": "ret",
}


def certificate(pki, name, ip=None, signer=None):
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=pki, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if signer is None:
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", f"/CN=Disposable Surf test {name} CA", "-keyout", f"{name}.key",
                "-out", f"{name}.pem")
        return
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={ip}",
            "-keyout", f"{name}.key", "-out", f"{name}.csr")
    (pki / "ext").write_text(f"subjectAltName=IP:{ip}\nextendedKeyUsage=serverAuth\n")
    openssl("x509", "-req", "-days", "1", "-in", f"{name}.csr", "-CA", f"{signer}.pem",
            "-CAkey", f"{signer}.key", "-CAcreateserial", "-extfile", "ext", "-out", f"{name}.pem")


class Fixture(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.server.requests.append(self.path)
        if self.path in self.server.redirects:
            self.send_response(302)
            self.send_header("Location", self.server.redirects[self.path])
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        data, kind, encoding = BODY, "text/plain", None
        if self.path == "/gui":
            data = b"<!doctype html><title>" + GUI_BODY + b"</title><h1>" + GUI_BODY + b"</h1>"
            kind = "text/html"
        elif self.path == "/over-budget":
            data = b"x" * (1024 * 1024 + 1)
        elif self.path in ("/style.css", "/foreign.css", "/oversize.css"):
            data = b"x" * (64 * 1024 + 1) if self.path == "/oversize.css" else STYLE_BODY
            kind = "text/css"
        elif self.path == "/wrong.css":
            data = STYLE_BODY
        elif self.path == "/long-csp":
            data, kind = b"<!doctype html><p>Long MIME with CSP</p>", LONG_CSP_TYPE
        elif self.path == "/anchor-document":
            spacer = b"<p>Page spacer for anchor navigation</p>" * 40
            data = (b"<!doctype html><title>Anchor test</title><h1 id=client>Original destination</h1>"
                    + spacer + b"<h1 id=server>" + ANCHOR_BODY + b"</h1>" + spacer)
            kind = "text/html"
        elif self.path in ("/gzip-good", "/gzip-too-large"):
            raw = (b"<!doctype html><title>Compressed test</title><h1>" + GZIP_BODY + b"</h1>"
                   if self.path == "/gzip-good" else b"x" * (16 * 1024 * 1024 + 1))
            data, kind, encoding = gzip.compress(raw, mtime=0), "text/html", "gzip"
        self.send_response(200)
        self.send_header("Content-Type", kind)
        if self.path == "/long-csp":
            self.send_header("Content-Security-Policy", "default-src 'none'")
        if encoding:
            self.send_header("Content-Encoding", encoding)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class LoopbackServer(http.server.ThreadingHTTPServer):
    def handle_error(self, request, address):
        if not isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError, ssl.SSLError)):
            super().handle_error(request, address)


def serve(pki, name):
    s = LoopbackServer(("127.0.0.1", 0), Fixture)
    s.redirects, s.requests = {}, []
    if name != "plain":
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(pki / f"{name}.pem", pki / f"{name}.key")
        s.socket = tls.wrap_socket(s.socket, server_side=True)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def boot(qemu, firmware, iso, scratch, nic, cases, graphical, gzip_regression, anchor_regression,
         stylesheet_regression=False):
    serial = scratch / "fixture.serial"
    serial.unlink(missing_ok=True)
    args = [qemu, "-L", firmware, "-cpu", "max", "-m", "512", "-netdev", nic,
            "-device", "e1000,netdev=nic", "-cdrom", iso, "-boot", "d", "-display", "none",
            "-serial", f"file:{serial}", "-monitor", "stdio", "-no-reboot"]
    with (scratch / "monitor.log").open("w") as log:
        q = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT)

        def monitor(cmd):
            q.stdin.write((cmd + "\n").encode())
            q.stdin.flush()

        def wait(marker, timeout=50):
            until = time.monotonic() + timeout
            while time.monotonic() < until:
                data = serial.read_text(errors="replace") if serial.exists() else ""
                if marker in data:
                    return data
                if q.poll() is not None:
                    raise RuntimeError("guest exited")
                time.sleep(.25)
            raise RuntimeError(f"serial marker missing: {marker}")

        def type_keys(s):
            for c in s + "\n":
                monitor(f"sendkey {TYPE.get(c, c)} 40")
                time.sleep(.07)

        def verify_screen(name, expected):
            image = scratch / f"gui-{name}.ppm"
            for _ in range(12):
                time.sleep(.6)
                monitor(f"screendump {image}")
                time.sleep(.25)
                ocr = subprocess.run(["tesseract", image, "stdout", "--psm", "6"],
                                     capture_output=True, text=True, check=True).stdout
                if expected.casefold() in ocr.casefold():
                    return
            raise RuntimeError(f"GUI marker {expected!r} absent from {image}: {ocr[-1200:]}")

        def navigate(url):
            monitor("sendkey ctrl-l 40")
            time.sleep(.30)  # let Ctrl go and the address field receive focus
            type_keys(url)

        try:
            wait("prompt drawn")
            time.sleep(2)
            for name, address, code in cases:
                type_keys(f"surf --fetch {address}; echo surf-{name}-$?")
                wait(f"surf-{name}-", 20)
                monitor(f"screendump {scratch / ('test-' + name + '.ppm')}")
                time.sleep(.2)
            data = serial.read_text(errors="replace")
            assert all(re.search(rf"^surf-{name}-{code}$", data, re.M)
                       for name, _, code in cases), data[-3000:]
            assert data.count(BODY.decode().strip()) >= 3
            assert data.count("the server certificate is not trusted for this address") >= 2
            assert "to an unsafe destination" in data
            assert "the response exceeded the browser's size limit" in data
            if stylesheet_regression:
                loc = "https://10.0.2.100:8443"
                for name, flag, path, status in (
                    ("style", "fetch-style", "/style-redirect", 0),
                    ("style-port", "fetch-style", "/style-foreign", 1),
                    ("style-mime", "fetch-style", "/wrong.css", 1),
                    ("style-size", "fetch-style", "/oversize.css", 1),
                    ("csp-long", "fetch", "/long-csp", 0),
                ):
                    type_keys(f"surf --{flag} {loc}{path}; echo surf-{name}-$?")
                    data = wait(f"surf-{name}-{status}", 20)
                    assert re.search(rf"^surf-{name}-{status}$", data, re.M), data[-3000:]
                assert STYLE_BODY.decode() in data
                assert LONG_CSP_TYPE + "; surf-no-external-style\t" in data
                print("PASS: verified stylesheet redirect, bounded MIME/size, alternate port denied, long CSP MIME intact.")
            if graphical:
                type_keys("desktop")
                time.sleep(3)
                monitor("sendkey meta_l-w")
                time.sleep(1)
                navigate("https://10.0.2.100:8443/gui")
                verify_screen("trusted", GUI_BODY.decode())
                navigate("https://10.0.2.100:8444/gui")
                verify_screen("wrong", "certificate is not trusted")
                print("PASS: Desktop Surf rendered the verified page and displayed certificate rejection.")
                if gzip_regression:
                    navigate("https://10.0.2.100:8443/gzip-good")
                    verify_screen("gzip-good", GZIP_BODY.decode())
                    navigate("https://10.0.2.100:8443/gzip-too-large")
                    verify_screen("gzip-too-large", "exceeds the decompression limit")
                    print("PASS: GUI decoded ordinary compressed HTML and declined expansion beyond 16 MiB.")
                if anchor_regression:
                    navigate("https://10.0.2.100:8443/anchor-entry#client")
                    verify_screen("redirect-anchor", ANCHOR_BODY.decode())
                    print("PASS: GUI jumped to the anchor supplied by the verified final redirect.")
        finally:
            if q.poll() is None:
                monitor("quit")
                q.wait(timeout=8)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("scratch", "mkiso", "tmt", "surf", "worker"):
        parser.add_argument(key, type=Path)
    parser.add_argument("--desktop", type=Path, help="also drive and check the Desktop Surf UI (tesseract required)")
    parser.add_argument("--gzip-regression", action="store_true", help="check valid gzip and over-limit expansion in GUI")
    parser.add_argument("--anchor-regression", action="store_true", help="check explicit redirect anchor in GUI")
    parser.add_argument("--stylesheet-regression", action="store_true",
                        help="check the native HTTPS stylesheet command and a long MIME field with CSP")
    args = parser.parse_args()
    if (args.gzip_regression or args.anchor_regression) and not args.desktop:
        parser.error("GUI regressions require --desktop")
    scratch = args.scratch.resolve()
    scratch.mkdir(parents=True, exist_ok=True)
    pkg = scratch / "fixture-only-packages"
    pkg.mkdir(exist_ok=True)
    for path in (args.surf, args.worker):
        shutil.copyfile(path, pkg / path.name)
    if args.desktop:
        shutil.copyfile(args.desktop, pkg / args.desktop.name)
    with tempfile.TemporaryDirectory(prefix="ephemeral-test-pki-", dir=scratch) as temp:
        pki = Path(temp)
        for ca in ("trusted", "untrusted"):
            certificate(pki, ca)
        certificate(pki, "good", "10.0.2.100", "trusted")
        certificate(pki, "wrong", "10.0.2.101", "trusted")
        certificate(pki, "unknown", "10.0.2.100", "untrusted")
        (pki / "fixture-ca.toml").write_text(
            'name = "ca-certificates"\nversion = "0.0.1"\narch = "x86_64"\n'
            'description = "Fixture CA. Do not release."\n\n'
            '[[files]]\nsrc = "trusted.pem"\ndest = "/etc/ssl/cert.pem"\n')
        subprocess.run([args.tmt.resolve(), "pack", pki / "fixture-ca.toml", "-o", pkg], check=True)
        iso = scratch / "surf-fixture-only.iso"
        cfg = scratch / "fixture.cfg"
        shutil.copyfile(os.environ["CFG"], cfg)
        names = "ca-certificates surf-transport surf" + (" desktop" if args.desktop else "")
        env = dict(os.environ, ISO_PACKAGES=names,
                   ISO_ROOT=str(scratch / "fixture-iso-stage"), PKG_DIR=str(pkg),
                   CFG=str(cfg), TMT_BIN=str(args.tmt.resolve()))
        subprocess.run(["bash", args.mkiso.resolve(), iso], env=env, check=True)
        with contextlib.ExitStack() as context:
            good, wrong, unknown, plain = [context.enter_context(serve(pki, name)) for name in TCP]
            loc = lambda port, scheme="https": f"{scheme}://10.0.2.100:{port}"
            good.redirects.update({"/redirect": "/page", "/down": loc(8446, "http") + "/leak",
                                   "/loop": "/loop", "/anchor-entry": "/anchor-document#server"})
            if args.stylesheet_regression:
                good.redirects.update({"/style-redirect": "/style.css",
                                       "/style-foreign": loc(8447) + "/foreign.css"})
            plain.redirects["/upgrade"] = loc(8443) + "/page"
            cases = [("plain", loc(8446, "http") + "/page", 0),
                     ("trusted", loc(8443) + "/redirect", 0),
                     ("wrong", loc(8444) + "/page", 1),
                     ("untrusted", loc(8445) + "/page", 1),
                     ("down", loc(8443) + "/down", 1),
                     ("upgrade", loc(8446, "http") + "/upgrade", 0),
                     ("loop", loc(8443) + "/loop", 1),
                     ("oversize", loc(8443) + "/over-budget", 1)]
            relay = Path(__file__).with_name("test-loopback-relay.py").resolve()
            nic = "user,id=nic,restrict=on"
            for port, server in enumerate((good, wrong, unknown, plain), start=8443):
                nic += f",guestfwd=tcp:10.0.2.100:{port}-cmd:{sys.executable} {relay} {server.server_port}"
            if args.stylesheet_regression:
                # The alternate port is independently reachable with the same trusted certificate.
                nic += f",guestfwd=tcp:10.0.2.100:8447-cmd:{sys.executable} {relay} {good.server_port}"
            try:
                boot(os.environ["AETERNA_QEMU"], os.environ["AETERNA_QEMU_FIRMWARE"], iso, scratch, nic, cases,
                     bool(args.desktop), args.gzip_regression, args.anchor_regression, args.stylesheet_regression)
            finally:
                for name, server in zip(TCP, (good, wrong, unknown, plain)):
                    print(f"{name} HTTP requests: {server.requests}", flush=True)
            expected = ["/redirect", "/page", "/down", "/page"] + ["/loop"] * 6 + ["/over-budget"]
            if args.stylesheet_regression:
                expected += ["/style-redirect", "/style.css", "/style-foreign",
                             "/wrong.css", "/oversize.css", "/long-csp"]
            if args.desktop:
                expected += ["/gui"]
            if args.gzip_regression:
                expected += ["/gzip-good", "/gzip-too-large"]
            if args.anchor_regression:
                expected += ["/anchor-entry", "/anchor-document"]
            assert good.requests == expected
            assert not wrong.requests and not unknown.requests
            assert plain.requests == ["/page", "/upgrade"], plain.requests
            print("PASS: native plain HTTP, verified HTTPS, safe redirects, hostname and CA rejection,"
                  " HTTPS downgrade refused; rejected destinations received no HTTP.")
            print("PASS: redirect loop stopped at the sixth response; 1 MiB + 1 byte refused.")


if __name__ == "__main__":
    main()
