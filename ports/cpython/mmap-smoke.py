# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 ospab

import errno
import mmap
import sys


def unsupported(operation, *args, **kwargs):
    try:
        operation(*args, **kwargs)
    except OSError as exc:
        assert exc.errno == errno.ENOTSUP, exc
    else:
        raise AssertionError(f"unsupported mmap operation succeeded: {operation}")


assert sys.platform == "aeterna", sys.platform
assert "mmap" in sys.builtin_module_names
size = 2 * mmap.PAGESIZE
sample = b"AETERNA private mapping\x00\xff"
assert not hasattr(mmap.mmap, "madvise")

for _ in range(8):
    with mmap.mmap(-1, size, flags=mmap.MAP_PRIVATE) as pages:
        assert pages[:] == bytes(size)
        pages[0:len(sample)] = sample
        pages.seek(mmap.PAGESIZE)
        assert pages.write(sample) == len(sample)
        assert pages[0:len(sample)] == pages[mmap.PAGESIZE:mmap.PAGESIZE + len(sample)] == sample
        unsupported(pages.resize, size * 2)
        unsupported(pages.flush)
        assert len(pages) == size
    assert pages.closed

unsupported(mmap.mmap, -1, size, flags=mmap.MAP_SHARED)
unsupported(mmap.mmap, -1, size, flags=mmap.MAP_PRIVATE, prot=mmap.PROT_READ)
unsupported(mmap.mmap, -1, size, flags=mmap.MAP_PRIVATE, offset=mmap.PAGESIZE)
with open(__file__, "rb") as source:
    unsupported(mmap.mmap, source.fileno(), 0, access=mmap.ACCESS_READ)
    unsupported(mmap.mmap, source.fileno(), 0, access=mmap.ACCESS_COPY)
print("CPYTHON PRIVATE MMAP READ WRITE CLOSE OK")
