#!/usr/bin/env python3
import json
import os
import re
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
VERSION_FILE = BASE_DIR / "version.py"

WATCH_EXTS = {".py", ".html", ".js", ".css"}
IGNORE_DIRS = {
    ".git",
    "__pycache__",
    "venv",
    ".venv",
    "node_modules",
    "uploads",
    "screenshots",
    ".agents",
    ".vscode",
    ".continue",
    ".letsencrypt",
    ".dns_credentials",
    "agents",
    "runners",
    "temp",
    "shellcodes",
    "logs",
}
IGNORE_FILES = {"version.py", "bump_version.py", "agent.py"}


def get_version() -> str:
    if not VERSION_FILE.exists():
        return "2.1.4"
    content = VERSION_FILE.read_text(encoding="utf-8")
    match = re.search(r'__version__\s*=\s*["\'](\d+)\.(\d+)\.(\d+)["\']', content)
    if not match:
        return "2.1.4"
    return f"{match.group(1)}.{match.group(2)}.{match.group(3)}"


def bump() -> str:
    if not VERSION_FILE.exists():
        VERSION_FILE.write_text('__version__ = "2.1.4"\n', encoding="utf-8")
        return "2.1.4"

    content = VERSION_FILE.read_text(encoding="utf-8")
    match = re.search(r'__version__\s*=\s*["\'](\d+)\.(\d+)\.(\d+)["\']', content)
    if not match:
        raise ValueError("Fant ikke gyldig versjonsstreng i version.py")

    major, minor, patch = map(int, match.groups())
    patch += 1
    if patch >= 100:
        minor += 1
        patch = 0
        if minor >= 100:
            major += 1
            minor = 0

    new_version = f"{major}.{minor}.{patch}"
    new_content = re.sub(
        r'(__version__\s*=\s*["\'])\d+\.\d+\.\d+(["\'])',
        rf'\g<1>{new_version}\g<2>',
        content
    )
    VERSION_FILE.write_text(new_content, encoding="utf-8")
    return new_version


def is_tracked_source_file(filepath: str | Path) -> bool:
    """Return True if filepath is a project source file that should trigger a version bump."""
    try:
        resolved = Path(filepath).resolve()
        rel = resolved.relative_to(BASE_DIR)
    except Exception:
        return False

    if resolved.name in IGNORE_FILES:
        return False
    if resolved.suffix.lower() not in WATCH_EXTS:
        return False
    if any(part in IGNORE_DIRS for part in rel.parts[:-1]):
        return False
    return True


def collect_source_mtimes() -> dict:
    """Collect modification times for project source files (excluding version.py, runtime dirs, db, logs, cache)."""
    mtimes = {}

    for root, dirs, files in os.walk(BASE_DIR):
        dirs[:] = [d for d in dirs if d not in IGNORE_DIRS]
        for fname in files:
            if fname in IGNORE_FILES:
                continue
            ext = os.path.splitext(fname)[1].lower()
            if ext not in WATCH_EXTS:
                continue
            fpath = os.path.join(root, fname)
            try:
                mtimes[fpath] = os.path.getmtime(fpath)
            except OSError:
                pass
    return mtimes


def _handle_antigravity_hook() -> None:
    """PostToolUse hook handler for Antigravity IDE/Agent file edits (debounced per turn)."""
    import time
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
        if not payload.get("error"):
            tool_call = payload.get("toolCall") or {}
            args = tool_call.get("args") or {}
            target_path = args.get("Path") or args.get("TargetFile") or ""
            if target_path and is_tracked_source_file(target_path):
                # Debounce: bump at most once per 45 seconds during multi-file agent turns
                recently_bumped = (
                    VERSION_FILE.exists()
                    and (time.time() - VERSION_FILE.stat().st_mtime) < 45
                )
                if not recently_bumped:
                    bump()
    except Exception:
        pass
    sys.stdout.write("{}\n")
    sys.stdout.flush()


if __name__ == "__main__":
    if "--from-hook" in sys.argv:
        _handle_antigravity_hook()
    else:
        print(f"Versjon oppdatert til: {bump()}")

