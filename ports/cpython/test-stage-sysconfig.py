# SPDX-License-Identifier: AGPL-3.0-only
"""Host-side test for the AETERNA sysconfig packaging filter."""

import json
from pathlib import Path
import runpy
import tempfile
import unittest


helper = runpy.run_path(str(Path(__file__).with_name("stage-sysconfig.py")))
stage = helper["stage"]
load_python_data = helper["load_python_data"]
PY_NAME = helper["PY_NAME"]
JSON_NAME = helper["JSON_NAME"]


def generated_pair(source, root):
    source.mkdir()
    build = {
        "MACHDEP": "aeterna", "VERSION": "3.14", "SOABI": "cpython-314",
        "HOST_GNU_TYPE": "x86_64-unknown-none", "Py_ENABLE_SHARED": 0,
        "SIZEOF_VOID_P": 8, "prefix": "/usr", "exec_prefix": "/usr",
        "BINDIR": "/usr/bin", "LIBDEST": "/usr/lib/python3.14", "PLATLIBDIR": "lib",
        "HAVE_POSIX_SPAWN": 1, "HAVE_FORK": 0, "ALT_SOABI": 0, "MODULE_ZLIB_STATE": "yes",
        "MODULE__SSL_STATE": "n/a", "CC": "bash " + root + "/cc-wrapper",
        "CONFIG_ARGS": "--with-build-python=" + root + "/python",
        "abs_srcdir": root + "/src", "srcdir": "..",
    }
    install = build | {"srcdir": root, "userbase": root + "/.local",
                       "projectbase": root + "/bin", "base": "/usr"}
    (source / PY_NAME).write_text(f"build_time_vars = {build!r}\n", encoding="utf-8")
    (source / JSON_NAME).write_text(json.dumps(install), encoding="utf-8")


class StageSysconfigTests(unittest.TestCase):
    def test_keeps_target_flags_without_builder_paths(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            generated_pair(root / "first", "/home/example-one")
            generated_pair(root / "second", r"C:\Users\example-two")
            stage(root / "first", root / "out-first")
            stage(root / "second", root / "out-second")
            for name in (PY_NAME, JSON_NAME):
                a = (root / "out-first" / name).read_bytes()
                b = (root / "out-second" / name).read_bytes()
                self.assertEqual(a, b)
                self.assertNotIn(b"example-", a)
            data = load_python_data(root / "out-first" / PY_NAME)
            install = json.loads((root / "out-first" / JSON_NAME).read_text(encoding="utf-8"))
            for config in (data, install):
                self.assertEqual(config["MACHDEP"], "aeterna")
                self.assertEqual(config["HAVE_POSIX_SPAWN"], 1)
                self.assertEqual(config["HAVE_FORK"], 0)
                self.assertEqual(config["ALT_SOABI"], 0)
                self.assertEqual(config["MODULE_ZLIB_STATE"], "yes")
                self.assertEqual(config["MODULE__SSL_STATE"], "n/a")
                self.assertNotIn("CC", config)
                self.assertNotIn("userbase", config)

    def test_rejects_noncanonical_values_and_divergent_target_pair(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            for n, change in enumerate((
                {"BINDIR": "/usr/local/builder-private/bin"},
                {"HAVE_POSIX_SPAWN": "/host-private/probe"},
                {"MODULE_ZLIB_STATE": r"C:\private\zlib"},
                {"HAVE_POSIX_SPAWN": 0},
            )):
                inp, out = root / f"input-{n}", root / f"output-{n}"
                generated_pair(inp, "/home/example")
                meta = inp / JSON_NAME
                obj = json.loads(meta.read_text(encoding="utf-8"))
                meta.write_text(json.dumps(obj | change), encoding="utf-8")
                with self.assertRaises(ValueError):
                    stage(inp, out)
                self.assertFalse(out.exists())

    def test_does_not_execute_generated_python_metadata(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            generated_pair(root / "in", "/home/example")
            (root / "in" / PY_NAME).write_text("build_time_vars = dict()\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                stage(root / "in", root / "out")
            self.assertFalse((root / "out").exists())


if __name__ == "__main__":
    unittest.main()
