#!/usr/bin/env python3
# @arsenal: winPEASx64.exe
"""
C2 Arsenal Extension: WinPEAS full-scan wrapper.

Stages winPEASx64.exe via arsenal_stage(), runs it byte-based,
parses output and returns structured high-risk findings as JSON.
Cleans up the binary after execution unless KEEP_BINARY = True.

Fixed: byte-based subprocess (no text=True) to avoid
       UnicodeDecodeError in _readerthread on cp1252 systems,
       robust _decode() fallback chain, raw_size sanity check.
"""

import json
import re
import os
import subprocess

KEEP_BINARY = False


def _decode(b: bytes) -> str:
    """Robust decoding: try utf-8, cp1252, latin-1, finally errors=replace."""
    if not b:
        return ""
    for enc in ("utf-8", "cp1252", "latin-1"):
        try:
            return b.decode(enc)
        except UnicodeDecodeError:
            continue
    return b.decode("utf-8", errors="replace")


def parse_winpeas(raw: str):
    """Extract high-value signals from WinPEAS output."""
    findings = {
        "tool": "winpeas",
        "high_risk": [],
        "medium_risk": [],
        "raw_size": len(raw or ""),
    }
    if not raw:
        return findings

    ansi = re.compile(r"\x1b\[[0-9;]*m")
    clean = ansi.sub("", raw)

    # (regex, label) — critical patterns from WinPEAS output
    critical = [
        (r"unquoted\s+service\s+path", "Unquoted Service Path"),
        (r"alwaysinstallelevated.*?(true|1|enabled)", "AlwaysInstallElevated"),
        (r"seimpersonate|seassignprimarytoken|sebackup|serestore|"
         r"setakeownership|sedebug|seloaddriver", "Dangerous Token Privilege"),
        (r"(password|credential|secret|passwd).{0,80}"
         r"(found|discovered|in file|plaintext)", "Credential Exposure"),
        (r"writable.{0,40}(service|binary|directory|registry|path)",
         "Writable Service/Binary"),
        (r"(cmdkey|vault|dpapi|credential manager).{0,60}"
         r"(credential|password|target|entry)", "Stored Credential"),
        (r"modifiable.{0,40}(service|path|directory)", "Modifiable Service"),
        (r"autologon|autologin", "Autologon Credentials"),
        (r"interesting\s+(files|directories)", "Interesting Files"),
    ]

    for line in clean.splitlines():
        s = line.strip()
        if not s or len(s) < 20:
            continue
        matched = False
        for pat, label in critical:
            if re.search(pat, s, re.IGNORECASE):
                findings["high_risk"].append(f"[{label}] {s[:400]}")
                matched = True
                break
        if matched:
            continue
        low = s.lower()
        if any(k in low for k in ("service", "registry", "permission",
                                   "schtask", "startup", "dll", "path")):
            if len(findings["medium_risk"]) < 80:
                findings["medium_risk"].append(s[:300])

    findings["high_risk"] = list(dict.fromkeys(findings["high_risk"]))[:120]
    findings["medium_risk"] = list(dict.fromkeys(findings["medium_risk"]))[:120]
    return findings


def main():
    bin_path = None
    try:
        bin_path = arsenal_stage("winPEASx64.exe", dest_name="wpe.exe")
        proc = subprocess.run(
            [bin_path],
            capture_output=True,          # bytes, NOT text=True
            timeout=300,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        raw = _decode(proc.stdout) + "\n" + _decode(proc.stderr)
    except subprocess.TimeoutExpired:
        print(json.dumps({"error": "winPEAS timed out after 300s"}))
        return
    except Exception as e:
        print(json.dumps({"error": f"winPEAS execution failed: {e}"}))
        return
    finally:
        if bin_path and not KEEP_BINARY:
            try:
                os.remove(bin_path)
            except Exception:
                pass

    # Sanity check: raw_size <= 1 means the reader thread never got data
    # (typical encoding crash) — not that WinPEAS found nothing.
    if len(raw) <= 1:
        print(json.dumps({
            "error": "winPEAS produced no readable output",
            "hint": "encoding/reader-thread failure — ensure capture_output "
                    "without text=True and that _decode() is used",
            "exit_code": proc.returncode,
        }))
        return

    result = parse_winpeas(raw)
    result["exit_code"] = proc.returncode
    result["raw_size"] = len(raw)
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()