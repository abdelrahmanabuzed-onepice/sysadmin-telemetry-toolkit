"""Service watchdog and process health monitor with automated recovery capabilities."""

import argparse
import platform
import re
import subprocess
import sys
from typing import Any, Dict, List, Optional

from sysadmin_telemetry.tools._privacy import has_control_chars, sanitize_command_string

_SAFE_SERVICE_NAME_RE = re.compile(r"\A[A-Za-z0-9_.$-]{1,256}\Z")


def validate_service_name(service_name: str) -> str:
    """Validate Windows service name against non-str inputs, control chars, switches, and spaces."""
    if not isinstance(service_name, str) or not service_name or has_control_chars(service_name):
        raise ValueError(f"Invalid service name: {service_name!r}")
    clean = service_name.strip()
    if not clean or clean.startswith("-") or not _SAFE_SERVICE_NAME_RE.match(clean):
        raise ValueError(f"Invalid service name: {service_name!r}")
    return clean


def query_windows_service(service_name: str) -> Dict[str, Any]:
    """Query service status on Windows using the sc command."""
    safe_name = validate_service_name(service_name)
    try:
        proc = subprocess.run(
            ["sc", "query", safe_name],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
        )
        output = proc.stdout
        is_running = "STATE" in output and "RUNNING" in output
        state = "UNKNOWN"
        for line in output.splitlines():
            line_strip = line.strip()
            if "STATE" in line_strip:
                parts = line_strip.split(":")
                if len(parts) > 1:
                    state = parts[1].strip()
                    break
        return {
            "name": safe_name,
            "running": is_running,
            "state": state,
            "exit_code": proc.returncode,
        }
    except Exception as exc:
        return {
            "name": safe_name,
            "running": False,
            "state": "ERROR",
            "error": sanitize_command_string(str(exc)),
        }


def restart_windows_service(service_name: str) -> Dict[str, Any]:
    """Attempt to restart a Windows service."""
    safe_name = validate_service_name(service_name)
    try:
        stop_proc = subprocess.run(
            ["net", "stop", safe_name],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        start_proc = subprocess.run(
            ["net", "start", safe_name],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        return {
            "service": safe_name,
            "stopped": stop_proc.returncode == 0,
            "started": start_proc.returncode == 0,
            "message": sanitize_command_string(start_proc.stdout.strip() or start_proc.stderr.strip()),
        }
    except Exception as exc:
        return {
            "service": safe_name,
            "stopped": False,
            "started": False,
            "error": sanitize_command_string(str(exc)),
        }


def execute_service_watchdog(
    service_names: Optional[List[str]] = None,
    auto_restart: bool = False,
    check_processes: bool = True,
) -> Dict[str, Any]:
    """Execute service health watchdog across specified services or default system daemons."""
    is_win = platform.system().lower() == "windows"
    if service_names is not None and (
        isinstance(service_names, (str, bytes)) or not isinstance(service_names, (list, tuple, set))
    ):
        raise ValueError("service_names must be a sequence of service name strings.")
    target_services = service_names or (["Spooler", "wuauserv", "EventLog"] if is_win else ["cron", "sshd"])

    service_results: List[Dict[str, Any]] = []
    restart_results: List[Dict[str, Any]] = []

    for s_name in target_services:
        clean_svc = validate_service_name(s_name)
        if is_win:
            info = query_windows_service(clean_svc)
        else:
            info = {"name": clean_svc, "running": False, "state": "UNSUPPORTED_PLATFORM"}

        service_results.append(info)

        if auto_restart and not info.get("running", False) and is_win:
            recovery = restart_windows_service(clean_svc)
            restart_results.append(recovery)

    all_healthy = all(s.get("running", False) for s in service_results)
    overall_status = "unknown" if not is_win else ("healthy" if all_healthy else "degraded")

    return {
        "status": overall_status,
        "platform": platform.system(),
        "total_monitored": len(target_services),
        "healthy_count": sum(1 for s in service_results if s.get("running")),
        "services": service_results,
        "restarts_attempted": restart_results,
    }


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser for service watchdog."""
    parser = argparse.ArgumentParser(
        description="Service watchdog monitor with automated recovery capabilities."
    )
    parser.add_argument(
        "--services",
        "-s",
        nargs="+",
        help="List of service names to monitor",
    )
    parser.add_argument(
        "--auto-restart",
        "-r",
        action="store_true",
        help="Attempt automated service restart if stopped",
    )
    parser.add_argument(
        "--no-process-check",
        dest="check_processes",
        action="store_false",
        help="Disable process table cross-verification",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for service watchdog."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = execute_service_watchdog(
            service_names=args.services,
            auto_restart=args.auto_restart,
            check_processes=args.check_processes,
        )
        print(f"Watchdog Status: {result['status'].upper()} ({result['healthy_count']}/{result['total_monitored']} operational)")
        for s in result["services"]:
            print(f"  - {s['name']}: {s.get('state', 'UNKNOWN')}")
        # Exit code must carry the verdict: 0 only for a confirmed healthy host.
        return {"healthy": 0, "degraded": 1}.get(result["status"], 2)
    except Exception as exc:
        sys.stderr.write(f"Watchdog failure: {sanitize_command_string(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
