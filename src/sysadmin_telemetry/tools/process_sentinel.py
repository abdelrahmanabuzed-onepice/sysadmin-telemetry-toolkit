"""Process sentinel, resource consumer profiler, and command-line obfuscation auditor."""

from __future__ import annotations

import argparse
import base64
import binascii
import csv
import io
import platform
import re
import subprocess
import sys
from typing import Any, Dict, List, Optional

from sysadmin_telemetry.tools._privacy import sanitize_command_string

_CARET_ESCAPE_RE = re.compile(r"\^([A-Za-z0-9_.:/\\-])")
_PS_ENC_RE = re.compile(
    r"(?i)(?:^|\s)-(?:e|en|enc|enco|encodedcommand)\s+[\"']?([A-Za-z0-9+/]{8,}={0,2})[\"']?"
)


def _normalize_obfuscated_cmdline(text: str) -> str:
    if not text:
        return ""
    cleaned = _CARET_ESCAPE_RE.sub(r"\1", text)
    return re.sub(r"`(?![nrt0`\"'abfv])([A-Za-z_])", r"\1", cleaned)


def _decode_single_ps_stage(cmdline: str) -> Optional[str]:
    deobf = _normalize_obfuscated_cmdline(cmdline)
    m = _PS_ENC_RE.search(deobf)
    if not m:
        return None
    b64 = m.group(1)
    padded = b64 + ("=" * ((4 - len(b64) % 4) % 4))
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    decoded = ""
    if len(raw) >= 2 and len(raw) % 2 == 0 and raw[1::2].count(0) >= max(1, len(raw) // 8):
        try:
            decoded = raw.decode("utf-16-le")
        except UnicodeDecodeError:
            decoded = ""
    if not decoded:
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            decoded = raw.decode("utf-16-le", errors="replace")
    printable = "".join(ch for ch in decoded if ch.isprintable() or ch in "\r\n\t").strip()
    return printable or None


def _decode_encoded_ps(cmdline: str, max_depth: int = 3) -> Optional[str]:
    """Decode single or nested Base64 PowerShell -EncodedCommand payloads safely."""
    stages: List[str] = []
    current = cmdline or ""
    for _ in range(max_depth):
        decoded = _decode_single_ps_stage(current)
        if not decoded or decoded in stages:
            break
        stages.append(decoded)
        current = decoded
    if not stages:
        return None
    return stages[0] if len(stages) == 1 else " | ".join(stages)


def get_windows_processes() -> List[Dict[str, Any]]:
    """Query running tasks using tasklist in CSV format."""
    try:
        proc = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        results: List[Dict[str, Any]] = []
        reader = csv.reader(io.StringIO(proc.stdout))
        for row in reader:
            if len(row) >= 5:
                image_name = row[0]
                pid = row[1]
                session_name = row[2]
                session_num = row[3]
                mem_str = row[4].replace(",", "").replace(" K", "").replace("K", "").strip()
                try:
                    mem_kb = int(mem_str)
                except ValueError:
                    mem_kb = 0
                results.append({
                    "image": image_name,
                    "pid": int(pid) if pid.isdigit() else pid,
                    "session": session_name,
                    "session_num": session_num,
                    "mem_kb": mem_kb,
                    "mem_mb": round(mem_kb / 1024, 2),
                })
        return results
    except Exception:
        return []


def execute_process_sentinel(
    mem_mb_threshold: float = 300.0,
    suspicious_patterns: Optional[List[str]] = None,
    processes_override: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Scan process table, inspect obfuscated/encoded command lines, and flag anomalies honestly."""
    is_win = platform.system().lower() == "windows"
    default_anomalies = [
        "mimikatz", "netcat", "nc.exe", "procdump", "pwdump",
        "powershell -enc", "powershell.exe -enc", "cmd.exe /c powershell",
        "vssadmin delete shadows", "set-mppreference", "certutil -urlcache",
        "mshta http", "bitsadmin /transfer", "wevtutil cl", "clear-eventlog",
        "ntdsutil", "netsh advfirewall", "comsvcs.dll", "minidump",
        "commandlineeventconsumer", "bcdedit", "lsass", "sekurlsa",
        "filtertoconsumerbinding", "ms-appinstaller:", "ms-msdt:",
        "frombase64string", "add-mppreference",
    ]
    patterns = [p.lower() for p in (suspicious_patterns or default_anomalies)]

    if processes_override is not None:
        processes = list(processes_override)
        telemetry_source = "custom_input"
    elif is_win:
        processes = get_windows_processes()
        telemetry_source = "live_tasklist" if processes else "unavailable"
    else:
        processes = []
        telemetry_source = "unavailable"

    high_memory_processes: List[Dict[str, Any]] = []
    anomalous_processes: List[Dict[str, Any]] = []

    for p in processes:
        mem_mb = float(p.get("mem_mb") or 0.0)
        image_raw = str(p.get("image") or "")
        cmdline_raw = str(p.get("command_line") or p.get("cmdline") or "")
        decoded_ps = _decode_encoded_ps(cmdline_raw) if cmdline_raw else None

        sanitized_proc: Dict[str, Any] = {
            **p,
            "image": sanitize_command_string(image_raw),
        }
        if cmdline_raw:
            sanitized_proc["command_line"] = sanitize_command_string(cmdline_raw)
        if decoded_ps:
            sanitized_proc["decoded_payload"] = sanitize_command_string(decoded_ps)

        if mem_mb >= mem_mb_threshold:
            high_memory_processes.append(sanitized_proc)

        search_haystack = " ".join(
            part for part in (
                image_raw.lower(),
                _normalize_obfuscated_cmdline(cmdline_raw).lower(),
                (decoded_ps or "").lower(),
            )
            if part
        )
        matched = [pat for pat in patterns if pat in search_haystack]
        if matched:
            flagged_proc = dict(sanitized_proc)
            flagged_proc["matched_patterns"] = matched
            anomalous_processes.append(flagged_proc)

    high_memory_processes.sort(key=lambda x: float(x.get("mem_mb") or 0.0), reverse=True)

    return {
        "status": "success",
        "platform": platform.system(),
        "telemetry_source": telemetry_source,
        "telemetry_available": bool(processes),
        "total_processes_scanned": len(processes),
        "high_memory_count": len(high_memory_processes),
        "high_memory_processes": high_memory_processes[:20],
        "anomalous_count": len(anomalous_processes),
        "anomalous_processes": anomalous_processes,
    }


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser for process sentinel."""
    parser = argparse.ArgumentParser(
        description="Process table sentinel and memory threshold profiler."
    )
    parser.add_argument(
        "--mem-threshold",
        "-m",
        type=float,
        default=300.0,
        help="Memory consumption threshold in MB to flag processes (default: 300.0 MB)",
    )
    parser.add_argument(
        "--suspicious",
        "-s",
        nargs="+",
        help="Additional process name patterns to flag as suspicious",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for process sentinel."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = execute_process_sentinel(
            mem_mb_threshold=args.mem_threshold,
            suspicious_patterns=args.suspicious,
        )
        print(f"Total Processes Scanned: {result['total_processes_scanned']}")
        print(f"Processes Exceeding {args.mem_threshold} MB: {result['high_memory_count']}")
        print(f"Anomalous Indicators: {result['anomalous_count']}")
        return 0
    except Exception as exc:
        sys.stderr.write(f"Process sentinel error: {sanitize_command_string(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
