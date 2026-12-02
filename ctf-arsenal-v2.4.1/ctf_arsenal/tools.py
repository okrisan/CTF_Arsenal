"""Safe, bounded adapters for local forensic command-line tools.

No shell is used. Only explicitly allowlisted executables can be invoked.
"""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import threading
import time
from pathlib import Path
from typing import Iterable, Sequence

# Logical tool name -> possible executable names (Kali package versions differ).
TOOL_CANDIDATES: dict[str, tuple[str, ...]] = {
    "file": ("file",),
    "exiftool": ("exiftool",),
    "binwalk": ("binwalk",),
    "ffprobe": ("ffprobe",),
    "ffmpeg": ("ffmpeg",),
    "tesseract": ("tesseract",),
    "steghide": ("steghide",),
    "zsteg": ("zsteg",),
    "strings": ("strings",),
    "xxd": ("xxd",),
    "foremost": ("foremost",),
    "7z": ("7z", "7zz"),
    "tshark": ("tshark",),
    "tcpdump": ("tcpdump",),
    "volatility": ("vol", "vol.py", "volatility3"),
    "mmls": ("mmls",),
    "fls": ("fls",),
    "fsstat": ("fsstat",),
    "pdfinfo": ("pdfinfo",),
    "pdftotext": ("pdftotext",),
    "pdftoppm": ("pdftoppm",),
    "pdfdetach": ("pdfdetach",),
    "identify": ("identify",),
    "pngcheck": ("pngcheck",),
    "oleid": ("oleid",),
    "olevba": ("olevba",),
    "mediainfo": ("mediainfo",),
    "qpdf": ("qpdf",),
    "mutool": ("mutool",),
    "ewfinfo": ("ewfinfo",),
    "sqlite3": ("sqlite3",),
    "readelf": ("readelf",),
    "objdump": ("objdump",),
}

# Only these logical names can be executed. This is deliberately separate from
# what is merely suggested in the report.
ALLOWLIST = frozenset(TOOL_CANDIDATES)


def resolve_tool(logical_name: str) -> str | None:
    if logical_name not in ALLOWLIST:
        return None
    for candidate in TOOL_CANDIDATES[logical_name]:
        found = shutil.which(candidate)
        if found:
            return found
    return None


def tool_inventory() -> dict[str, dict[str, str | bool | None]]:
    inventory: dict[str, dict[str, str | bool | None]] = {}
    for logical_name, candidates in TOOL_CANDIDATES.items():
        resolved = resolve_tool(logical_name)
        inventory[logical_name] = {
            "available": resolved is not None,
            "path": resolved,
            "candidates": ", ".join(candidates),
        }
    return inventory


def run_tool(
    logical_name: str,
    args: Sequence[str | Path],
    *,
    cwd: Path,
    timeout: int = 20,
    max_output: int = 20_000,
) -> dict:
    """Run an allowlisted program without a shell and with strict limits."""
    executable = resolve_tool(logical_name)
    if executable is None:
        return {
            "tool": logical_name,
            "available": False,
            "ok": False,
            "error": f"{logical_name}: programma non installato",
        }

    argv = [executable]
    for arg in args:
        value = str(arg)
        if "\x00" in value:
            return {"tool": logical_name, "available": True, "ok": False,
                    "error": "Argomento non valido (byte NUL)"}
        argv.append(value)

    started = time.monotonic()
    captured = bytearray()
    truncated = [False]
    max_output = max(0, int(max_output))
    process = None
    reader = None
    timed_out = False
    try:
        process = subprocess.Popen(
            argv,
            cwd=str(cwd),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            shell=False,
            close_fds=True,
            start_new_session=True,
            env={"PATH": os.environ.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
                 "HOME": str(cwd), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
        )

        def drain_output() -> None:
            assert process is not None and process.stdout is not None
            while True:
                chunk = process.stdout.read(8192)
                if not chunk:
                    break
                remaining = max_output - len(captured)
                if remaining > 0:
                    captured.extend(chunk[:remaining])
                if len(chunk) > remaining:
                    truncated[0] = True

        reader = threading.Thread(target=drain_output, daemon=True)
        reader.start()
        try:
            process.wait(timeout=max(1, min(int(timeout), 180)))
        except subprocess.TimeoutExpired:
            timed_out = True
            # Kill the whole process group (for example ffmpeg plus helper processes).
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                process.kill()
            process.wait()
        reader.join()
        if process.stdout is not None:
            process.stdout.close()
        output = captured.decode("utf-8", "replace")
        result = {
            "tool": logical_name,
            "available": True,
            "ok": (process.returncode == 0 and not timed_out),
            "duration_seconds": round(time.monotonic() - started, 3),
            "output": output,
            "truncated": truncated[0],
        }
        if timed_out:
            result["timed_out"] = True
            result["error"] = f"Timeout dopo {timeout}s"
        else:
            result["returncode"] = process.returncode
        return result
    except OSError as exc:
        return {
            "tool": logical_name,
            "available": True,
            "ok": False,
            "duration_seconds": round(time.monotonic() - started, 3),
            "error": str(exc),
        }



def display_command(logical_name: str, args: Iterable[str | Path]) -> str:
    """Readable POSIX command line for a report; never executed as a shell."""
    import shlex
    executable = resolve_tool(logical_name) or logical_name
    return shlex.join([executable, *(str(arg) for arg in args)])
