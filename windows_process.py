"""Launch Windows PowerShell without inheriting PyInstaller's bundled DLL path.

The toolkit uses the OS-provided PowerShell, not a PATH/current-directory match.
Only a frozen Windows build needs temporary DLL search-path sanitation.
"""
from __future__ import annotations

import ctypes
import os
from pathlib import Path
import subprocess
import sys
from threading import Lock

_spawn_lock = Lock()


def system_powershell() -> str:
    """Return the fixed OS PowerShell executable, or fail without a PATH fallback."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    get_directory = kernel.GetSystemDirectoryW
    get_directory.argtypes = [ctypes.POINTER(ctypes.c_wchar), ctypes.c_uint]
    get_directory.restype = ctypes.c_uint
    buffer = ctypes.create_unicode_buffer(32768)
    length = get_directory(buffer, len(buffer))
    if not length or length >= len(buffer):
        raise OSError("Could not determine the Windows system directory.")
    exe = Path(buffer.value) / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    if not exe.is_file():
        raise RuntimeError("Windows PowerShell was not found in the system directory.")
    return str(exe)


def _set_dll_directory(path: str | None) -> None:
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    setter = kernel.SetDllDirectoryW
    setter.argtypes = [ctypes.c_wchar_p]
    setter.restype = ctypes.c_int
    if not setter(path):
        raise OSError("Could not prepare the Windows DLL search path.")


def _child_environment(bundle: Path) -> dict[str, str]:
    """Remove PATH entries inside the PyInstaller extraction directory."""
    env = os.environ.copy()
    paths = []
    root = os.path.normcase(os.path.abspath(bundle))
    for item in env.get("PATH", "").split(os.pathsep):
        if not item:
            continue
        try:
            # Lexical normalization avoids touching unrelated filesystem or UNC paths.
            candidate = os.path.normcase(os.path.abspath(item.strip('"')))
            inside = os.path.commonpath((root, candidate)) == root
        except (OSError, ValueError):
            inside = False
        if not inside:
            paths.append(item)
    env["PATH"] = os.pathsep.join(paths)
    return env


def run_powershell(args: list[str], timeout: int = 35) -> subprocess.CompletedProcess:
    options = dict(encoding="utf-8", errors="replace",
                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if sys.platform != "win32" or not getattr(sys, "frozen", False):
        return subprocess.run(args, capture_output=True, timeout=timeout, check=False, **options)

    # PyInstaller changes its process DLL search path; Windows inherits it
    # into child processes. Clear it for process creation, then restore it
    # before releasing the lock. The collectors may run concurrently.
    bundle = Path(sys._MEIPASS)
    env = _child_environment(bundle)
    proc = None
    with _spawn_lock:
        _set_dll_directory(None)
        try:
            proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    stdin=subprocess.DEVNULL, env=env, **options)
        finally:
            try:
                _set_dll_directory(str(bundle))
            except OSError:
                if proc is not None:
                    proc.kill()
                    proc.communicate()
                raise

    with proc:
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            raise
        except BaseException:
            proc.kill()
            raise
    return subprocess.CompletedProcess(args, proc.returncode, stdout, stderr)
