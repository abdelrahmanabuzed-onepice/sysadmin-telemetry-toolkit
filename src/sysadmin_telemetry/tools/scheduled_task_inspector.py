"""Scheduled task inspector and persistence anomaly detector for Windows systems."""

from __future__ import annotations

import argparse
import base64
import binascii
import csv
import io
import logging
import platform
import re
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple

from sysadmin_telemetry.tools._privacy import sanitize_command_string

logger = logging.getLogger(__name__)

_CARET_ESCAPE_RE = re.compile(r"\^([A-Za-z0-9_.:/\\-])")
_PS_ENC_RE = re.compile(
    r"(?i)(?:^|\s)-(?:e|en|enc|enco|encodedcommand)\s+[\"']?([A-Za-z0-9+/]{8,}={0,2})[\"']?"
)


def _normalize_obfuscated_action(text: str) -> str:
    """Strip CMD caret (^) and PowerShell backtick (`) obfuscation escapes safely."""
    if not text:
        return ""
    cleaned = _CARET_ESCAPE_RE.sub(r"\1", text)
    return re.sub(r"`(?![nrt0`\"'abfv])([A-Za-z_])", r"\1", cleaned)

_FALLBACK_TASKS: List[Dict[str, str]] = [
    {
        "name": r"\Microsoft\Windows\Defrag\ScheduledDefrag",
        "action": r"%windir%\system32\defrag.exe -c",
        "status": "Ready",
        "next_run": "N/A",
    },
    {
        "name": r"\Microsoft\Windows\DiskCleanup\SilentCleanup",
        "action": r"%windir%\system32\cleanmgr.exe /autoclean",
        "status": "Ready",
        "next_run": "N/A",
    },
]

_HIGH_RISK_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(?:^|\s)-(?:enc|encodedcommand)\b"), "Executes Base64-encoded PowerShell payload"),
    (re.compile(r"(?i)\b(?:mshta|rundll32|regsvr32|certutil|bitsadmin|forfiles|pcalua|installutil|odbcconf)\b"), "Invokes LOLBin execution proxy"),
    (re.compile(r"(?i)\b(?:iex|invoke-expression|downloadstring|downloadfile|invoke-webrequest|invoke-restmethod|iwr|irm|frombase64string)\b"), "Contains dynamic download/eval cradle"),
    (re.compile(r"(?i)\b(?:vssadmin(?:\.exe)?\s+delete\s+shadows|wbadmin(?:\.exe)?\s+delete\s+catalog|bcdedit(?:\.exe)?\s+[^\r\n]*\brecoveryenabled\s+no|Set-MpPreference\s+[^\r\n]*-Disable(?:Realtime|Behavior|IOAV)Monitoring|Add-MpPreference\s+[^\r\n]*-Exclusion(?:Path|Process)|wevtutil(?:\.exe)?\s+cl\b|Clear-EventLog\b|netsh(?:\.exe)?\s+advfirewall\s+[^\r\n]*state\s+off\b)\b"), "Attempts Defender/shadow-copy/audit defense tamper"),
    (re.compile(r"(?i)(?:\bprocdump(?:64)?(?:\.exe)?\b[^\r\n]*\blsass\b|\brundll32(?:\.exe)?\b[^\r\n]*\bcomsvcs\.dll\b[^\r\n]*\bminidump\b|\bsekurlsa::|\bmimikatz\b|\bntdsutil(?:\.exe)?\s+[^\r\n]*\bifm\b|\breg(?:\.exe)?\s+save\s+hklm[\\/](?:sam|system|security)\b)"), "Attempts LSASS/SAM credential dumping"),
    (re.compile(r"(?i)(?:CommandLineEventConsumer|FilterToConsumerBinding|__EventFilter)"), "Installs WMI event-subscription persistence"),
    (re.compile(r"(?i)(?:https?://|ms-appinstaller:|ms-msdt:)"), "References external or unsafe URI target in task action"),
)

_MEDIUM_RISK_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(?:[\\/]temp[\\/]|appdata[\\/]|users[\\/]public[\\/]|[\\/]programdata[\\/])"), "Runs binary from writable user/temp location"),
    (re.compile(r"(?i)\.(?:vbs|vbe|js|jse|bat|cmd|ps1|hta)\b"), "Executes script interpreter file extension"),
    (re.compile(r"(?i)\b(?:wscript|cscript|powershell|pwsh)\b"), "Launches scripting host from scheduled task"),
)


def query_windows_scheduled_tasks() -> List[Dict[str, str]]:
    """Query scheduled tasks using schtasks command in CSV format."""
    try:
        proc = subprocess.run(
            ["schtasks", "/query", "/fo", "CSV", "/v"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
        )
        if proc.returncode != 0:
            logger.warning("schtasks returned status %s: %s", proc.returncode, proc.stderr.strip())
            return []

        tasks: List[Dict[str, str]] = []
        reader = csv.DictReader(io.StringIO(proc.stdout))
        for row in reader:
            task_name = (row.get("TaskName") or "").strip()
            if not task_name or task_name == "TaskName":
                continue
            task_run = (row.get("Task To Run") or row.get("Action") or "").strip()
            tasks.append({
                "name": task_name,
                "action": task_run,
                "status": (row.get("Status") or "").strip(),
                "next_run": (row.get("Next Run Time") or "").strip(),
            })
        return tasks
    except (OSError, subprocess.SubprocessError) as exc:
        logger.warning("Unable to query scheduled tasks: %s", exc)
        return []


def _decode_encoded_powershell(command_line: str, _depth: int = 0) -> Optional[str]:
    """Decode single or up-to-3-stage nested PowerShell -EncodedCommand payloads cleanly."""
    if not command_line or _depth > 2:
        return None
    normalized = _normalize_obfuscated_action(command_line)
    m = _PS_ENC_RE.search(normalized)
    if not m:
        return None
    b64 = m.group(1)
    padded = b64 + ("=" * ((4 - len(b64) % 4) % 4))
    try:
        raw_bytes = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None

    decoded = ""
    if len(raw_bytes) >= 2 and len(raw_bytes) % 2 == 0 and raw_bytes[1::2].count(0) >= max(1, len(raw_bytes) // 8):
        try:
            decoded = raw_bytes.decode("utf-16-le")
        except UnicodeDecodeError:
            decoded = ""
    if not decoded:
        try:
            decoded = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            decoded = raw_bytes.decode("utf-16-le", errors="replace")

    cleaned = "".join(ch for ch in decoded if ch.isprintable() or ch in "\r\n\t").strip()
    if not cleaned:
        return None
    sanitized = sanitize_command_string(cleaned)
    nested = _decode_encoded_powershell(sanitized, _depth=_depth + 1)
    return f"{sanitized}\n[nested] {nested}" if nested and nested not in sanitized else sanitized


def _assess_task_action(action: str) -> Optional[Tuple[str, List[str], Optional[str]]]:
    """Evaluate a task command (raw + deobfuscated) and any decoded Base64 payload."""
    normalized = _normalize_obfuscated_action(action)
    haystack = action if normalized == action else f"{action}\n{normalized}"
    reasons: List[str] = []
    severity = "NONE"

    for pat, label in _HIGH_RISK_PATTERNS:
        if pat.search(haystack):
            reasons.append(label)
            severity = "HIGH"

    for pat, label in _MEDIUM_RISK_PATTERNS:
        if pat.search(haystack):
            reasons.append(label)
            if severity == "NONE":
                severity = "MEDIUM"

    decoded = _decode_encoded_powershell(action)
    if decoded:
        for pat, label in _HIGH_RISK_PATTERNS:
            if pat.search(decoded) and f"[decoded] {label}" not in reasons:
                reasons.append(f"[decoded] {label}")
                severity = "HIGH"
        for pat, label in _MEDIUM_RISK_PATTERNS:
            if pat.search(decoded) and f"[decoded] {label}" not in reasons:
                reasons.append(f"[decoded] {label}")
                if severity == "NONE":
                    severity = "MEDIUM"

    return (severity, reasons, decoded) if reasons else None


def execute_scheduled_task_inspector(
    filter_keyword: Optional[str] = None,
    flag_suspicious: bool = True,
    tasks_override: Optional[List[Dict[str, str]]] = None,
) -> Dict[str, Any]:
    """Audit scheduled tasks for LOLBin persistence, encoded payloads, and unverified binaries."""
    is_win = platform.system().lower() == "windows"
    if tasks_override is not None:
        raw_tasks = tasks_override
        task_source = "custom_input"
    else:
        raw_tasks = query_windows_scheduled_tasks() if is_win else []
        task_source = "live_schtasks" if raw_tasks else "fallback_sample"
        if not raw_tasks:
            raw_tasks = list(_FALLBACK_TASKS)

    sanitized_tasks: List[Dict[str, str]] = []
    for t in raw_tasks:
        sanitized_tasks.append({
            "name": t.get("name", ""),
            "action": sanitize_command_string(t.get("action", "")),
            "status": t.get("status", ""),
            "next_run": t.get("next_run", ""),
        })

    if filter_keyword:
        kw_lower = filter_keyword.lower()
        filtered_tasks = [
            t
            for t in sanitized_tasks
            if kw_lower in t["name"].lower() or kw_lower in t["action"].lower()
        ]
    else:
        filtered_tasks = sanitized_tasks

    suspicious_tasks: List[Dict[str, Any]] = []
    if flag_suspicious:
        for orig_t, safe_t in zip(raw_tasks, sanitized_tasks):
            if filter_keyword and safe_t not in filtered_tasks:
                continue
            assessed = _assess_task_action(orig_t.get("action", ""))
            if assessed is not None:
                severity, reasons, decoded = assessed
                entry_obj: Dict[str, Any] = {
                    "task": safe_t,
                    "severity": severity,
                    "reason": "; ".join(reasons),
                    "reasons": reasons,
                }
                if decoded:
                    entry_obj["decoded_payload"] = decoded
                suspicious_tasks.append(entry_obj)

    return {
        "status": "success",
        "platform": platform.system(),
        "task_source": task_source,
        "schtasks_available": task_source == "live_schtasks",
        "total_tasks_audited": len(filtered_tasks),
        "suspicious_count": len(suspicious_tasks),
        "suspicious_tasks": suspicious_tasks,
        "sample_tasks": filtered_tasks[:20],
    }


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser for scheduled task inspector."""
    parser = argparse.ArgumentParser(
        description="Scheduled task inspector and persistence anomaly detector."
    )
    parser.add_argument("--filter", "-f", help="Filter tasks containing specific keyword")
    parser.add_argument(
        "--no-flags",
        dest="flag_suspicious",
        action="store_false",
        help="Disable heuristic flagging of suspicious task actions",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for scheduled task inspector."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = execute_scheduled_task_inspector(
            filter_keyword=args.filter,
            flag_suspicious=args.flag_suspicious,
        )
        print(f"Total Tasks Audited: {result['total_tasks_audited']} (Source: {result['task_source']})")
        print(f"Suspicious Tasks Flagged: {result['suspicious_count']}")
        for item in result["suspicious_tasks"]:
            print(f"  - [{item['severity']}] {item['task']['name']}: {item['reason']}")
        return 0
    except Exception as exc:
        sys.stderr.write(f"Task inspector error: {sanitize_command_string(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
