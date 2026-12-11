#------------------------------------------------------------------------------
# Wyrm — wyrm/sysres.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Per-process resource readings with no third-party dependency (no psutil).

Used by the tab strip to show each tab's memory on hover, like Brave. Everything is best-effort: a reading that
can't be taken returns None, and the caller just omits it. Nothing here polls — a value is read only when asked
(on hover), so it adds no background cost."""
from __future__ import annotations

import sys


def rss_bytes(pid: int) -> int | None:
    """Resident memory (working set) of a process, in bytes, or None if it can't be read."""
    if not pid or pid <= 0:
        return None
    try:
        if sys.platform == "win32":
            return _rss_windows(pid)
        if sys.platform == "linux":
            return _rss_linux(pid)
        if sys.platform == "darwin":
            return _rss_macos(pid)
    except Exception:  # noqa: BLE001  # a diagnostic reading must never raise into the UI
        return None
    return None


def _rss_windows(pid: int) -> int | None:
    import ctypes
    from ctypes import wintypes

    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)

    class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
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

    h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return None
    try:
        counters = PROCESS_MEMORY_COUNTERS()
        counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
        if not psapi.GetProcessMemoryInfo(h, ctypes.byref(counters), counters.cb):
            return None
        return int(counters.WorkingSetSize)
    finally:
        kernel32.CloseHandle(h)


def _rss_linux(pid: int) -> int | None:
    with open(f"/proc/{pid}/statm", encoding="ascii") as f:
        resident_pages = int(f.read().split()[1])   # field 2 = resident set size, in pages
    import resource
    return resident_pages * resource.getpagesize()


def _rss_macos(pid: int) -> int | None:
    import subprocess
    out = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)],   # noqa: S607  # fixed argv, pid is an int
                         capture_output=True, text=True, timeout=1.5)
    txt = out.stdout.strip()
    return int(txt) * 1024 if txt.isdigit() else None   # ps reports RSS in KiB


def human_bytes(n: int) -> str:
    """A compact size like '128 MB' or '1.2 GB'."""
    if n < 1024 * 1024:
        return f"{max(1, n // 1024)} KB"
    mb = n / (1024 * 1024)
    if mb < 1024:
        return f"{mb:.0f} MB"
    return f"{mb / 1024:.1f} GB"
