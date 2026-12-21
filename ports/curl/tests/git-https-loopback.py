#!/usr/bin/env python3
"""Exercise stock Git Smart HTTP through verified TLS on loopback only."""
import argparse
import http.server
import json
import os
from pathlib import Path
import ssl
import sys
import subprocess
import tempfile
import threading
from urllib.parse import urlsplit


def run(*args, cwd, env=None, ok=True, data=None):
    command = subprocess.run(args, cwd=cwd, env=env, input=data,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             timeout=30, check=False)
    if ok and command.returncode:
        raise RuntimeError(f"{args[0]} {args[1]} exited {command.returncode}: "
                           f"{command.stderr.decode(errors='replace')}")
    return command


class LoopbackServer(http.server.ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        if isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError)):
            return
        super().handle_error(request, client_address)


class Backend(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def serve_git(self):
        target = urlsplit(self.path)
        if target.path not in ("/test.git/info/refs", "/test.git/git-upload-pack",
                               "/test.git/git-receive-pack"):
            self.send_error(404)
            return
        try:
            count = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_error(400)
            return
        if not 0 <= count <= 2 * 1024 * 1024:
            self.send_error(413)
            return
        data = self.rfile.read(count)
        env = self.server.git_env | {
            "GIT_PROJECT_ROOT": str(self.server.root),
            "GIT_HTTP_EXPORT_ALL": "1",
            "PATH_INFO": target.path,
            "QUERY_STRING": target.query,
            "REQUEST_METHOD": self.command,
            "CONTENT_TYPE": self.headers.get("Content-Type", ""),
            "CONTENT_LENGTH": str(count),
            "HTTP_GIT_PROTOCOL": self.headers.get("Git-Protocol", ""),
        }
        try:
            response = run(str(self.server.backend), cwd=self.server.root,
                           env=env, data=data).stdout
            raw_headers, body = response.split(b"\r\n\r\n", 1)
            headers = [header.decode("ascii").split(": ", 1)
                       for header in raw_headers.split(b"\r\n")]
            status = next((int(v.split(" ", 1)[0]) for k, v in headers
                           if k.lower() == "status"), 200)
        except (RuntimeError, ValueError, UnicodeError, subprocess.TimeoutExpired):
            self.send_error(502)
            return
        self.send_response(status)
        for key, value in headers:
            if key.lower() not in ("status", "content-length"):
                self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = serve_git
    do_POST = serve_git


def report_client_children(trace_path, operation):
    print(f"{operation}:")
    for line in trace_path.read_text().splitlines():
        record = json.loads(line)
        if record.get("event") != "child_start":
            continue
        argv = record["argv"]
        # Print executable and subcommand only: no URL, repository, or path.
        program = Path(argv[0]).name
        if program == "git" and len(argv) > 1 and not argv[1].startswith("-"):
            program += " " + argv[1]
        print(f"  {program} ({'explicit' if record.get('cd') else 'inherited'} cwd)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trace-client", action="store_true",
                        help="report transport and pack helper processes used by clone and push")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="aeterna-git-https-") as tmp:
        root = Path(tmp)
        # Keep host Git config and credentials out of the acceptance fixture.
        env = {"PATH": os.environ["PATH"], "HOME": tmp, "LC_ALL": "C",
               "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
               "GIT_TERMINAL_PROMPT": "0"}
        git = lambda *args, cwd=root, **kw: run("git", *args, cwd=cwd, env=env, **kw)
        openssl = lambda *args: run("openssl", *args, cwd=root, env=env)
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=Disposable fixture CA", "-keyout", "ca.key",
                "-out", "ca.pem")
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj",
                "/CN=localhost", "-keyout", "server.key", "-out", "server.csr")
        (root / "extensions").write_text("subjectAltName=DNS:localhost\n"
                                         "extendedKeyUsage=serverAuth\n")
        openssl("x509", "-req", "-days", "1", "-in", "server.csr",
                "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
                "-extfile", "extensions", "-out", "server.pem")
        git("init", "--bare", "--initial-branch=main", "test.git")
        git("--git-dir=test.git", "config", "http.receivepack", "true")
        git("init", "--initial-branch=main", "seed")
        (root / "seed" / "hello.txt").write_text("before\n")
        git("add", "hello.txt", cwd=root / "seed")
        identity = ("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid")
        git(*identity, "commit", "-m", "Seed fixture", cwd=root / "seed")
        git("push", str(root / "test.git"), "main", cwd=root / "seed")

        with LoopbackServer(("127.0.0.1", 0), Backend) as server:
            server.git_env = env.copy()
            server.root = root
            server.backend = Path(git("--exec-path").stdout.decode().strip()) / "git-http-backend"
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(root / "server.pem", root / "server.key")
            server.socket = context.wrap_socket(server.socket, server_side=True)
            watcher = threading.Thread(target=server.serve_forever, daemon=True)
            watcher.start()
            port = server.server_port
            url = f"https://localhost:{port}/test.git"
            tls = ("-c", "http.sslVerify=true", "-c", f"http.sslCAInfo={root / 'ca.pem'}")
            try:
                without_ca = git("-c", "http.sslVerify=true", "ls-remote", url, ok=False)
                assert without_ca.returncode and b"certificate" in without_ca.stderr.lower()
                bad_name = git(*tls, "ls-remote", f"https://127.0.0.1:{port}/test.git", ok=False)
                assert bad_name.returncode and (b"certificate" in bad_name.stderr.lower()
                                                or b"name" in bad_name.stderr.lower())
                trace_path = root / "git-client-trace.json"
                if args.trace_client:
                    env["GIT_TRACE2_EVENT"] = str(trace_path)
                git(*tls, "clone", url, "client")
                if args.trace_client:
                    report_client_children(trace_path, "clone")
                    trace_path.unlink()
                    del env["GIT_TRACE2_EVENT"]
                client = root / "client"
                assert (client / "hello.txt").read_text() == "before\n"
                (client / "hello.txt").write_text("after\n")
                git("add", "hello.txt", cwd=client)
                git(*identity, "commit", "-m", "Edit over TLS fixture", cwd=client)
                if args.trace_client:
                    env["GIT_TRACE2_EVENT"] = str(trace_path)
                git(*tls, "push", "origin", "main", cwd=client)
                if args.trace_client:
                    report_client_children(trace_path, "push")
                    trace_path.unlink()
                    del env["GIT_TRACE2_EVENT"]
                git(*tls, "clone", url, "verify")
                assert (root / "verify" / "hello.txt").read_text() == "after\n"
                assert git("rev-parse", "HEAD", cwd=client).stdout == git(
                    "rev-parse", "HEAD", cwd=root / "verify").stdout
            finally:
                server.shutdown()
                watcher.join()
        print("PASS: missing CA rejected, wrong hostname rejected, clone/commit/push/clone")


if __name__ == "__main__":
    main()
