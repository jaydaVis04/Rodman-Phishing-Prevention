#!/usr/bin/env python3
import platform

from backend.src.sandbox.mac.sandbox_mac import sandbox_check_mac
from backend.src.sandbox.linux.sandbox_linux import sandbox_check_linux
from backend.src.sandbox.windows.sandbox_windows import sandbox_check_windows

# Platform detection
def sandbox_check(url) -> str:
    s = platform.system().lower()
    if s == "darwin":
        check = sandbox_check_mac(url)
        return check
    if s == "linux":
        check = sandbox_check_linux(url)
        return check
    if s == "windows":
        check = sandbox_check_windows(url)
        return check
    return "unknown"