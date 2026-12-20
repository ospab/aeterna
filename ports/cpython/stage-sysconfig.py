# SPDX-License-Identifier: AGPL-3.0-only
"""Project CPython's generated target metadata into the installed runtime."""

import ast
import json
from pathlib import Path
import pprint
import re
import sys


PY_NAME = "_sysconfigdata__aeterna_.py"
JSON_NAME = "_sysconfig_vars__aeterna_.json"
LIB = "/usr/lib/python3.14"
TARGET = {
    "MACHDEP": "aeterna", "VERSION": "3.14", "SOABI": "cpython-314",
    "HOST_GNU_TYPE": "x86_64-unknown-none", "Py_ENABLE_SHARED": 0,
    "SIZEOF_VOID_P": 8, "prefix": "/usr", "exec_prefix": "/usr",
    "BINDIR": "/usr/bin", "LIBDEST": LIB, "PLATLIBDIR": "lib",
}
PATHS = {
    "prefix": "/usr", "exec_prefix": "/usr", "base": "/usr",
    "platbase": "/usr", "installed_base": "/usr", "installed_platbase": "/usr",
    "BINDIR": "/usr/bin", "LIBDIR": "/usr/lib", "SCRIPTDIR": "/usr/lib",
    "LIBDEST": LIB, "BINLIBDEST": LIB, "DESTLIB": LIB, "MACHDESTLIB": LIB,
    "DESTSHARED": LIB + "/lib-dynload", "datarootdir": "/usr/share",
    "MANDIR": "/usr/share/man", "INCLUDEDIR": "/usr/include",
    "CONFINCLUDEDIR": "/usr/include", "INCLUDEPY": "/usr/include/python3.14",
    "CONFINCLUDEPY": "/usr/include/python3.14",
    "TZPATH": "/usr/share/zoneinfo:/usr/lib/zoneinfo:/usr/share/lib/zoneinfo:/etc/zoneinfo",
}
TEXT = frozenset("""
    ABIFLAGS ABI_THREAD EXT_SUFFIX HOST_GNU_TYPE LDVERSION MACHDEP
    MULTIARCH PLATLIBDIR SOABI TEST_MODULES VERSION WHEEL_PKG_DIR
    abiflags abi_thread implementation implementation_lower platlibdir
    py_version py_version_short py_version_nodot py_version_nodot_plat
""".split())
NUMBERS = frozenset("""
    ALT_SOABI ENABLE_IPV6 PY_COERCE_C_LOCALE Py_DEBUG Py_ENABLE_SHARED Py_GIL_DISABLED
    WITH_DOC_STRINGS WITH_MIMALLOC WITH_PYMALLOC WORDS_BIGENDIAN
""".split())
IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
TOKEN = re.compile(r"[A-Za-z0-9._+-]*\Z")
STATES = {"yes", "missing", "disabled", "n/a"}


def load_python_data(path):
    body = ast.parse(path.read_text(encoding="utf-8")).body
    if (len(body) != 1 or not isinstance(body[0], ast.Assign) or
            len(body[0].targets) != 1 or not isinstance(body[0].targets[0], ast.Name) or
            body[0].targets[0].id != "build_time_vars"):
        raise ValueError("unexpected Python metadata format")
    return ast.literal_eval(body[0].value)


def runtime_data(config):
    if not isinstance(config, dict):
        raise ValueError("expected a sysconfig dictionary")
    for key, expected in TARGET.items():
        if type(config.get(key)) is not type(expected) or config[key] != expected:
            raise ValueError(f"not the expected AETERNA target: {key}")
    result = {}
    for key, value in config.items():
        # Do not publish host tool invocations, source paths or arbitrary
        # values. Keep ABI, feature and module information from the target.
        if not isinstance(key, str) or not IDENT.fullmatch(key):
            continue
        if key in PATHS:
            valid = value == PATHS[key]
        elif key in TEXT:
            valid = isinstance(value, str) and TOKEN.fullmatch(value)
        elif key in NUMBERS or key.startswith(("HAVE_", "SIZEOF_", "ALIGNOF_")):
            valid = type(value) is int
        elif key.startswith("MODULE_") and key.endswith("_STATE"):
            valid = isinstance(value, str) and value in STATES
        else:
            continue
        if not valid:
            raise ValueError(f"unexpected runtime metadata value: {key}")
        result[key] = value
    return result


def stage(source, destination):
    if source.resolve() == destination.resolve():
        raise ValueError("generated metadata and install output must be separate")
    py = runtime_data(load_python_data(source / PY_NAME))
    js = runtime_data(json.loads((source / JSON_NAME).read_text(encoding="utf-8")))
    if any(key not in js or js[key] != value for key, value in py.items()):
        raise ValueError("generated Python and JSON target metadata disagree")
    destination.mkdir(parents=True, exist_ok=True)
    (destination / PY_NAME).write_text(
        "# CPython target configuration, filtered for the AETERNA runtime.\n"
        "build_time_vars = " + pprint.pformat(py, sort_dicts=True) + "\n",
        encoding="utf-8", newline="\n",
    )
    (destination / JSON_NAME).write_text(
        json.dumps(js, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n",
    )


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: stage-sysconfig.py GENERATED_DIR OUTPUT_DIR")
    try:
        stage(Path(sys.argv[1]), Path(sys.argv[2]))
    except (OSError, SyntaxError, ValueError):
        # The input may contain a builder's private paths; do not echo it.
        raise SystemExit("cpython: cannot stage safe AETERNA target sysconfig metadata") from None
