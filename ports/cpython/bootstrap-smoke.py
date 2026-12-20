"""Run with this bootstrap's target python, inside a disposable AETERNA VM."""

import importlib.machinery
import json
import math
import os
import sys
import sysconfig
import threading
import zlib

assert sys.platform == "aeterna", sys.platform
assert sys.version_info[:3] == (3, 14, 11), sys.version
assert sys.executable == "/usr/bin/python3", sys.executable
assert sys.prefix == sys.exec_prefix == "/usr", (sys.prefix, sys.exec_prefix)
assert "/usr/lib/python3.14" in sys.path, sys.path
assert sysconfig.get_config_var("MACHDEP") == "aeterna"
assert sysconfig.get_config_var("SOABI") == "cpython-314"
assert sysconfig.get_config_var("Py_ENABLE_SHARED") == 0
assert sysconfig.get_path("stdlib") == "/usr/lib/python3.14"
assert sysconfig.get_config_var("CC") is None
assert sysconfig._safe_realpath("/usr/bin/../bin/python3") == "/usr/bin/python3"
assert json.loads(json.dumps({"sum": sum(x * x for x in range(20))})) == {"sum": 2470}
assert math.isqrt(81) == 9
assert not importlib.machinery.EXTENSION_SUFFIXES, importlib.machinery.EXTENSION_SUFFIXES

assert "zlib" in sys.builtin_module_names
assert zlib.ZLIB_VERSION == zlib.ZLIB_RUNTIME_VERSION == "1.4"
raw = bytes(range(256)) * 4 + b"AETERNA\x00zlib\xff"
packed = zlib.compress(raw)
assert packed != raw and zlib.decompress(packed) == raw
try:
    zlib.decompress(b"not a zlib stream")
except zlib.error:
    pass
else:
    raise AssertionError("zlib accepted invalid input")
print("AETERNA zlib 1.4 round trip and invalid input passed")

path = "/tmp/aeterna-cpython-bootstrap-{}".format(os.getpid())
payload = "AETERNA \u2603\n"
with open(path, "x", encoding="utf-8") as fp:
    assert fp.write(payload) == len(payload)
try:
    with open(path, encoding="utf-8") as fp:
        assert fp.read() == payload
finally:
    os.unlink(path)

# This SDK intentionally cannot create user threads.  Check that it says so
# instead of reporting success or silently running the callback synchronously.
worker = threading.Thread(target=lambda: None)
try:
    worker.start()
except RuntimeError as err:
    assert "start new thread" in str(err), err
else:
    worker.join(timeout=1)
    raise AssertionError("unexpected thread creation: revisit bootstrap support")

print("AETERNA CPython 3.14.11 bootstrap smoke passed")
