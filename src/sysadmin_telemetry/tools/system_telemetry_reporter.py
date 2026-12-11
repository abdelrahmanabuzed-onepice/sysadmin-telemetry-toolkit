"""System telemetry snapshot reporter for CPU, memory, disk, and network interfaces."""

import argparse
import csv
import io
import json
import os
import platform
import shutil
import socket
import sys
import time
from typing import Any, Dict, List, Optional

from sysadmin_telemetry.tools._privacy import (
    atomic_write_text,
    is_local_ip,
    sanitize_command_string,
    validate_safe_output_path,
)


def _csv_safe_cell(val: Any) -> str:
    """Neutralize spreadsheet formulas (=,+,-,@,tab,CR,VT,FF,leading-space) and flatten newlines before CSV serialization."""
    text = sanitize_command_string(str(val if val is not None else "")).replace("\r\n", "\n").replace("\r", "\n")
    stripped = text.lstrip(" \t\r\n\x0b\x0c")
    if text and (
        text[0] in ("=", "+", "-", "@", "\t", "\r", "\x0b", "\x0c")
        or (stripped and stripped[0] in ("=", "+", "-", "@"))
    ):
        return "'" + text
    return text


def redact_ip_address(ip_str: str) -> str:
    """Mask non-private IP addresses to protect public network identity."""
    if not isinstance(ip_str, str):
        return "[REDACTED-IP]"
    clean = ip_str.strip()
    if not clean or clean.lower() == "localhost" or is_local_ip(clean):
        return ip_str
    return "[REDACTED-IP]"


def execute_system_telemetry_reporter(
    output_format: str = "json",
    output_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Capture comprehensive telemetry snapshot including CPU, storage, and network state."""
    if not isinstance(output_format, str) or output_format.lower() not in ("json", "csv"):
        raise ValueError(f"Unsupported output_format: {output_format!r}. Choose 'json' or 'csv'.")
    fmt = output_format.lower()
    if output_path is not None:
        validate_safe_output_path(output_path, label="output_path")

    hostname = socket.gethostname()
    try:
        raw_ip = socket.gethostbyname(hostname)
        host_ip = redact_ip_address(raw_ip)
    except Exception:
        host_ip = "127.0.0.1"

    # Disk usage for current drive
    root_path = os.path.abspath(os.sep)
    total_b, used_b, free_b = shutil.disk_usage(root_path)

    snapshot = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": {
            "name": sanitize_command_string(hostname),
            "ip": host_ip,
            "platform": platform.platform(),
            "architecture": platform.machine(),
            "processor": platform.processor(),
            "cpu_cores": os.cpu_count() or 1,
            "python_version": platform.python_version(),
        },
        "storage": {
            "root_mount": sanitize_command_string(root_path),
            "total_gb": round(total_b / (1024**3), 2),
            "used_gb": round(used_b / (1024**3), 2),
            "free_gb": round(free_b / (1024**3), 2),
            "utilization_percent": round((used_b / total_b) * 100, 2) if total_b else 0,
        },
    }

    if output_path:
        if fmt == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["Metric", "Value"])
            writer.writerow(["Timestamp", snapshot["timestamp"]])
            writer.writerow(["Hostname", _csv_safe_cell(hostname)])
            writer.writerow(["Platform", _csv_safe_cell(snapshot["host"]["platform"])])
            writer.writerow(["CPU Cores", snapshot["host"]["cpu_cores"]])
            writer.writerow(["Root Total GB", snapshot["storage"]["total_gb"]])
            writer.writerow(["Root Free GB", snapshot["storage"]["free_gb"]])
            atomic_write_text(output_path, buf.getvalue(), encoding="utf-8", newline="")
        else:
            atomic_write_text(
                output_path,
                json.dumps(snapshot, indent=2, ensure_ascii=False),
                encoding="utf-8",
                newline="",
            )

    return {
        "status": "success",
        "format": fmt,
        "output_path": sanitize_command_string(output_path) if output_path else None,
        "telemetry": snapshot,
    }


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser for telemetry reporter."""
    parser = argparse.ArgumentParser(
        description="System telemetry snapshot reporter for CPU, storage, and host metrics."
    )
    parser.add_argument(
        "--format",
        "-f",
        choices=["json", "csv"],
        default="json",
        help="Export serialization format (default: json)",
    )
    parser.add_argument(
        "--output",
        "-o",
        help="Optional destination file path to save snapshot",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for telemetry reporter."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = execute_system_telemetry_reporter(
            output_format=args.format,
            output_path=args.output,
        )
        snap = result["telemetry"]
        print(f"Host: {snap['host']['name']} ({snap['host']['platform']})")
        print(f"Cores: {snap['host']['cpu_cores']} | Disk Utilization: {snap['storage']['utilization_percent']}%")
        if result["output_path"]:
            print(f"Report written to: {result['output_path']}")
        return 0
    except Exception as exc:
        sys.stderr.write(f"Telemetry reporter error: {sanitize_command_string(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
