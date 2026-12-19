#!/usr/bin/env python3
"""Measure the peak memory of the geofeed crawl's parse step, from the cached downloads only.

It does the work of `update._load("geofeed")` -- find the feed URLs in the registry dumps, then
parse every feed -- but reads each feed from the cache that an earlier crawl filled, so it opens no
socket. The obligation `geofeed.crawl-memory` is that the peak stays under 1 GB.

    python tools/measure_crawl_memory.py [DATA_DIR] [--tracemalloc]

DATA_DIR defaults to ./data and holds `downloads/` (the dumps) and `downloads/feeds/`.
The figure is the process's peak working set (Windows) or peak RSS (elsewhere); --tracemalloc adds
the Python-allocated peak, at a large cost in time.
"""

from __future__ import annotations

import sys
import time
import tracemalloc
from pathlib import Path

from ipcontext import fetch
from ipcontext.sources import geofeed
from ipcontext.update import _lines

LIMIT = 1 << 30


def peak_bytes() -> int:
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = Counters()
        counters.cb = ctypes.sizeof(counters)
        kernel = ctypes.windll.kernel32  # type: ignore[attr-defined,unused-ignore]
        kernel.GetCurrentProcess.restype = wintypes.HANDLE
        psapi = ctypes.windll.psapi  # type: ignore[attr-defined,unused-ignore]
        psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
        ok = psapi.GetProcessMemoryInfo(
            kernel.GetCurrentProcess(), ctypes.byref(counters), counters.cb
        )
        if not ok:
            raise OSError("GetProcessMemoryInfo failed")
        return int(counters.PeakWorkingSetSize)
    import resource

    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return peak if sys.platform == "darwin" else peak * 1024


def main(argv: list[str]) -> int:
    trace = "--tracemalloc" in argv
    args = [a for a in argv if not a.startswith("--")]
    data = Path(args[0] if args else "data")
    downloads, feeds = data / "downloads", data / "downloads" / "feeds"
    dumps = sorted(p for p in downloads.glob("*.db*.gz") if "inet" in p.name or "afrinic" in p.name)
    if not dumps or not feeds.is_dir():
        print(f"nothing to measure under {data}: need registry dumps and cached feeds")
        return 2
    if trace:
        tracemalloc.start()
    started = time.monotonic()
    references = [ref for path in dumps for ref in geofeed.references(_lines(path))]
    urls = list(dict.fromkeys(url for _, url in references if geofeed.fetchable(url)))
    cached = missing = 0

    def body(url: str) -> bytes | None:
        nonlocal cached, missing
        path = fetch.cache_path(url, feeds)
        if not path.is_file():
            missing += 1
            return None
        cached += 1
        return path.read_bytes()

    records = sum(1 for _ in geofeed.collect(references, body))
    peak = peak_bytes()
    print(f"dumps: {len(dumps)}  references: {len(references)}  urls: {len(urls)}")
    print(f"feeds read from cache: {cached}  not cached: {missing}  records: {records}")
    print(f"seconds: {time.monotonic() - started:.0f}")
    print(f"peak process memory: {peak / 2**20:.0f} MiB (limit {LIMIT / 2**20:.0f} MiB)")
    if trace:
        print(f"peak Python allocations: {tracemalloc.get_traced_memory()[1] / 2**20:.0f} MiB")
    return 0 if peak < LIMIT else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
