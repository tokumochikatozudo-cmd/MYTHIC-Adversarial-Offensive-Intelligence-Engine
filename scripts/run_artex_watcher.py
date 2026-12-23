"""Windows Task Scheduler entry point for the read-only ARTEX watcher."""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from mythic_paths import private_data_root


def _timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def main() -> int:
    if os.name != "nt":
        raise RuntimeError("the supervised ARTEX watcher launcher requires Windows")

    workspace = Path(__file__).resolve().parent.parent
    local_app_data = private_data_root()
    log_dir = local_app_data / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    stdout_path = log_dir / "artex-watch.supervised.stdout.log"
    stderr_path = log_dir / "artex-watch.supervised.stderr.log"

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    kernel32.ReleaseMutex.argtypes = [ctypes.c_void_p]
    kernel32.ReleaseMutex.restype = ctypes.c_int
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int

    mutex = kernel32.CreateMutexW(None, True, r"Local\MYTHIC-ARTEX-EvidenceWatcher")
    if not mutex:
        raise ctypes.WinError(ctypes.get_last_error())
    if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
        kernel32.CloseHandle(mutex)
        with stderr_path.open("a", encoding="utf-8") as stream:
            stream.write(f"{_timestamp()} duplicate watcher launch skipped\n")
        return 0

    exit_code = 1
    try:
        environment = os.environ.copy()
        environment["PYTHONIOENCODING"] = "utf-8"
        with stdout_path.open("a", encoding="utf-8", newline="\n") as stdout, \
                stderr_path.open("a", encoding="utf-8", newline="\n") as stderr:
            stdout.write(f"{_timestamp()} supervised watcher starting\n")
            stdout.flush()
            completed = subprocess.run(
                [
                    sys.executable,
                    "-u",
                    str(workspace / "mythic.py"),
                    "artex",
                    "watch",
                    "--interval-seconds",
                    "60",
                ],
                cwd=workspace,
                env=environment,
                stdout=stdout,
                stderr=stderr,
                check=False,
            )
            exit_code = completed.returncode
            stdout.write(f"{_timestamp()} watcher exited with code {exit_code}\n")
            stdout.flush()
    finally:
        kernel32.ReleaseMutex(mutex)
        kernel32.CloseHandle(mutex)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
