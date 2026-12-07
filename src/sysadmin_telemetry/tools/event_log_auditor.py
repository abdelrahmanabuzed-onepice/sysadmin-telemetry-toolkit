"""Windows event log auditor for system, security, and anti-forensics event identification."""

from __future__ import annotations

import argparse
import platform
import subprocess
import sys
from typing import Any, Dict, List, Optional

from sysadmin_telemetry.tools._privacy import sanitize_command_string

_HIGH_SIGNAL_SECURITY_IDS: Dict[str, str] = {
    "1102": "Security Audit Log Cleared (Event 1102)",
    "1100": "Event Logging Service Shut Down (Event 1100)",
    "104": "System Event Log Cleared (Event 104)",
    "1116": "Windows Defender Malware Detected (Event 1116)",
    "5001": "Windows Defender Real-Time Protection Disabled (Event 5001)",
    "5007": "Windows Defender Configuration Changed (Event 5007)",
    "4698": "Scheduled Task Created (Event 4698)",
    "4719": "System Audit Policy Changed (Event 4719)",
    "4720": "User Account Created (Event 4720)",
    "4722": "User Account Enabled (Event 4722)",
    "4724": "Attempt Made to Reset Account Password (Event 4724)",
    "4728": "Member Added to Security-Enabled Global Group (Event 4728)",
    "4732": "Member Added to Security-Enabled Local Group (Event 4732)",
    "4756": "Member Added to Security-Enabled Universal Group (Event 4756)",
    "7045": "New Service Installed (Event 7045)",
}


def _validate_log_channel(log_name: str, max_events: int) -> str:
    """Validate event log channel name and count against option/control injection."""
    clean = (log_name or "").strip()
    if any(ch in (log_name or "") for ch in ("\r", "\n", "\x00")) or not clean or clean.startswith("/") or any(c.isspace() for c in clean):
        raise ValueError("Log name contains forbidden control characters, whitespace, or switch prefix.")
    if isinstance(max_events, bool) or not isinstance(max_events, int) or max_events < 1:
        raise ValueError("max_events must be >= 1.")
    return clean


def query_wevtutil(log_name: str, max_events: int) -> List[Dict[str, Any]]:
    """Query Windows event logs using built-in wevtutil utility."""
    clean_log = _validate_log_channel(log_name, max_events)
    try:
        proc = subprocess.run(
            ["wevtutil", "qe", clean_log, f"/c:{max_events}", "/rd:true", "/f:text"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        if proc.returncode != 0:
            return []

        raw_events = proc.stdout.split("Event[")
        events: List[Dict[str, Any]] = []

        for chunk in raw_events:
            if not chunk.strip():
                continue
            event_dict: Dict[str, str] = {}
            for line in chunk.splitlines():
                if ":" in line:
                    parts = line.split(":", 1)
                    k = parts[0].strip()
                    v = parts[1].strip()
                    if k in ("Event ID", "Level", "Date", "Source", "Task"):
                        event_dict[k] = sanitize_command_string(v)
            if event_dict:
                events.append(event_dict)

        return events
    except Exception:
        return []


def execute_event_log_auditor(
    log_name: str = "System",
    max_events: int = 50,
    filter_level: Optional[str] = None,
    events_override: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Audit Windows system or security event logs cleanly without fabricating simulated records."""
    clean_log = _validate_log_channel(log_name, max_events)

    is_win = platform.system().lower() == "windows"
    if events_override is not None:
        raw_events = events_override
        event_source = "custom_input"
    elif is_win:
        raw_events = query_wevtutil(clean_log, max_events)
        event_source = "live_wevtutil" if raw_events else "unavailable"
    else:
        raw_events = []
        event_source = "unavailable"

    events: List[Dict[str, Any]] = []
    for item in raw_events:
        san = {str(k): sanitize_command_string(str(v)) for k, v in item.items()}
        events.append(san)

    critical_events: List[Dict[str, Any]] = []
    anti_forensics_events: List[Dict[str, Any]] = []
    for ev in events:
        lvl = ev.get("Level", "").lower()
        ev_id = str(ev.get("Event ID", "")).strip()
        if ev_id in _HIGH_SIGNAL_SECURITY_IDS:
            flagged = dict(ev)
            flagged["security_note"] = _HIGH_SIGNAL_SECURITY_IDS[ev_id]
            anti_forensics_events.append(flagged)

        if filter_level:
            if filter_level.lower() in lvl:
                critical_events.append(ev)
        elif lvl in ("error", "critical", "warning") or ev_id in _HIGH_SIGNAL_SECURITY_IDS:
            critical_events.append(ev)

    return {
        "status": "success",
        "event_source": event_source,
        "events_available": bool(events),
        "log_name": log_name,
        "scanned_count": len(events),
        "critical_count": len(critical_events),
        "anti_forensics_count": len(anti_forensics_events),
        "anti_forensics_events": anti_forensics_events[:25],
        "critical_events": critical_events[:25],
        "events": events[:max_events],
    }


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser for event log auditor."""
    parser = argparse.ArgumentParser(
        description="Windows event log auditor for system and security diagnostics."
    )
    parser.add_argument("--log", "-l", default="System", help="Event log channel name (e.g. System, Application)")
    parser.add_argument("--max", "-m", type=int, default=50, help="Maximum events to query (default: 50)")
    parser.add_argument("--level", help="Filter by severity level (Critical, Error, Warning)")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for event log auditor."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = execute_event_log_auditor(
            log_name=args.log,
            max_events=args.max,
            filter_level=args.level,
        )
        print(f"Log Channel: {result['log_name']} | Total Retrieved: {result['scanned_count']}")
        print(f"Flagged Critical / Warning Events: {result['critical_count']} | High-Signal Security Events: {result['anti_forensics_count']}")
        for af in result["anti_forensics_events"]:
            print(f"  [SECURITY] {af.get('security_note', '')} ({af.get('Date', '')})")
        return 0
    except Exception as exc:
        sys.stderr.write(f"Event auditor error: {sanitize_command_string(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
