# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 ospab

import errno
import fcntl
import os
import subprocess
import sys

PYTHON = "/usr/bin/python3"
assert sys.platform == "aeterna", sys.platform
assert not hasattr(os, "fork")
assert not hasattr(os, "execv")
assert os.getcwd() == "/", os.getcwd()


def unsupported(*args, **kwargs):
    try:
        subprocess.Popen(*args, **kwargs)
    except OSError as exc:
        assert exc.errno == errno.ENOTSUP, exc
    else:
        raise AssertionError(f"unsupported request unexpectedly started: {kwargs!r}")


# The deliberately inheritable descriptor must stay in the parent only.
with open(__file__, "rb") as source:
    inherited = fcntl.fcntl(source, fcntl.F_DUPFD, 40)
    try:
        os.set_inheritable(inherited, True)
        code = """
import errno, os, sys
try:
    os.fstat(int(sys.argv[2]))
except OSError as exc:
    assert exc.errno == errno.EBADF, exc
else:
    raise AssertionError('unexpected inherited descriptor')
assert os.getcwd() == '/'
head = sys.argv[1].encode() + b':' + os.environ['AETERNA_SPAWN_QA'].encode()
sys.stdout.buffer.write(head + b':' + sys.stdin.buffer.read())
sys.stderr.write('child stderr\\n')
sys.exit(23)
"""
        data = b"binary stdin\x00\xff\n"
        args = [PYTHON, "-I", "-B", "-S", "-c", code, "ordinary argv", str(inherited)]
        with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env={"AETERNA_SPAWN_QA": "real env"}) as child:
            stdout, stderr = child.communicate(data)
            assert child.wait() == child.poll() == 23
            assert stdout == b"ordinary argv:real env:" + data, stdout
            assert stderr == b"child stderr\n", stderr
        assert os.get_inheritable(inherited)
        os.fstat(inherited)
        simple = [PYTHON, "-I", "-B", "-S", "-c", "raise SystemExit(99)"]
        unsupported(simple, pass_fds=(inherited,))
        unsupported(simple, preexec_fn=lambda: None)
        unsupported(simple, cwd="/tmp")
        unsupported(simple, umask=0o077)
        unsupported(simple, start_new_session=True)
        unsupported(simple, process_group=0)
        unsupported(simple, user=0)
        unsupported(simple, close_fds=False)
        unsupported(simple, restore_signals=False)
        unsupported(simple, pipesize=4096)
        unsupported("python3", shell=True)
        unsupported(["python3", "-V"])
        old = os.getcwd()
        os.chdir("/tmp")
        try:
            unsupported(simple)
        finally:
            os.chdir(old)
        try:
            subprocess.Popen(["/usr/bin/aeterna-qa-does-not-exist"])
        except FileNotFoundError as exc:
            assert exc.errno == errno.ENOENT, exc
        else:
            raise AssertionError("missing executable unexpectedly started")
    finally:
        os.close(inherited)

print("CPYTHON NATIVE SPAWN ARGV STDIN STDOUT WAIT OK")
