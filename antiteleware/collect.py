"""Platform dispatcher for host collection.

snapshot() returns a list of observation dicts with an identical schema on every
supported OS, so the detection layer never needs to know the platform.
Supported: Linux (/proc) and Windows 10/11 (PowerShell). Other platforms return
an empty snapshot rather than raising.
"""
from __future__ import annotations

import sys


def platform_name() -> str:
    if sys.platform.startswith("linux"):
        return "linux"
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return sys.platform


def snapshot() -> list[dict]:
    plat = platform_name()
    if plat == "linux":
        from . import proc_linux
        return proc_linux.snapshot()
    if plat == "windows":
        from . import collect_windows
        return collect_windows.snapshot()
    if plat == "macos":
        from . import collect_macos
        return collect_macos.snapshot()
    return []
