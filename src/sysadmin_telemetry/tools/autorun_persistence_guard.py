"""Autorun persistence auditor for Windows registry run keys and startup directories."""

from __future__ import annotations

import argparse
import logging
import os
import platform
import re
import stat as stat_mod
import sys
from typing import Any, Dict, List, Optional, Tuple

from sysadmin_telemetry.tools._privacy import (
    has_symlink_or_reparse_ancestor,
    is_symlink_or_reparse,
    sanitize_command_string,
)

logger = logging.getLogger(__name__)

try:
    import winreg
except ImportError:
    winreg = None  # type: ignore

_AUTORUN_RULES: Tuple[Tuple[re.Pattern[str], str, str], ...] = (
    (re.compile(r"(?i)(?:^|\s)-(?:ec|en(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)\b"), "HIGH", "Executes Base64-encoded PowerShell payload"),
    (re.compile(r"(?i)\b(?:mshta|rundll32|regsvr32|certutil|bitsadmin|forfiles|pcalua|installutil|odbcconf|msbuild|csc|mavinject|syncappvpublishingserver|wmic(?:\.exe)?\s+process\s+call\s+create)\b"), "HIGH", "Invokes LOLBin persistence proxy"),
    (re.compile(r"(?i)\b(?:iex|invoke-expression|downloadstring|downloadfile|invoke-webrequest|invoke-restmethod|iwr|irm|frombase64string)\b"), "HIGH", "Contains dynamic download/eval cradle"),
    (re.compile(r"(?i)\b(?:Set-MpPreference\s+[^\r\n]*-Disable(?:RealtimeMonitoring|BehaviorMonitoring|IOAVMonitoring|IOAVProtection|ArchiveScanning|ScriptScanning|IntrusionPreventionSystem|EmailScanning)|Add-MpPreference\s+[^\r\n]*-Exclusion(?:Path|Extension|Process|IpAddress)|Stop-Service\s+[^\r\n]*WinDefend|sc(?:\.exe)?\s+(?:stop|config)\s+WinDefend|taskkill(?:\.exe)?\s+[^\r\n]*MsMpEng\.exe|reg(?:\.exe)?\s+(?:add|delete)\s+[^\r\n]*(?:\\Windows\s+Defender[^\r\n]*(?:DisableRealtimeMonitoring|DisableAntiSpyware|DisableBehaviorMonitoring|DisableIOAVProtection|DisableArchiveScanning|DisableScriptScanning|TamperProtection)|\\Control\\Lsa[^\r\n]*RunAsPPL|\\WDigest[^\r\n]*UseLogonCredential)|Set-ItemProperty[^\r\n]*(?:\\Windows\s+Defender[^\r\n]*(?:DisableRealtimeMonitoring|DisableAntiSpyware|DisableBehaviorMonitoring|DisableIOAVProtection|DisableScriptScanning|TamperProtection)|\\Control\\Lsa[^\r\n]*RunAsPPL|\\WDigest[^\r\n]*UseLogonCredential)|vssadmin(?:\.exe)?\s+delete\s+shadows|wbadmin(?:\.exe)?\s+delete\s+catalog|bcdedit(?:\.exe)?\s+[^\r\n]*\brecoveryenabled\s+no|wevtutil(?:\.exe)?\s+cl\b|Clear-EventLog\b|netsh(?:\.exe)?\s+advfirewall\s+[^\r\n]*state\s+off\b)"), "HIGH", "Attempts Defender/shadow-copy/audit defense tamper"),
    (re.compile(r"(?i)\b(?:amsiInitFailed|AmsiUtils|AmsiScanBuffer|Set-ExecutionPolicy\s+(?:Unrestricted|Bypass))\b"), "HIGH", "Attempts AMSI bypass or execution policy weakening"),
    (re.compile(r"(?i)(?:\bprocdump(?:64)?(?:\.exe)?\b[^\r\n]*\blsass\b|\brundll32(?:\.exe)?\b[^\r\n]*\bcomsvcs\.dll\b[^\r\n]*\bminidump\b|\bsekurlsa::|\bmimikatz\b|\bntdsutil(?:\.exe)?\s+[^\r\n]*\bifm\b|\breg(?:\.exe)?\s+save\s+hklm[\\/](?:sam|system|security)\b)"), "HIGH", "Attempts LSASS/SAM credential dumping"),
    (re.compile(r"(?i)(?:CommandLineEventConsumer|FilterToConsumerBinding|__EventFilter)"), "HIGH", "Installs WMI event-subscription persistence"),
    (re.compile(r"(?i)(?:ms-appinstaller:|ms-msdt:|ms-cxh:|ms-cxh-full:|ms-officecmd:|search-ms:|powershell:|jscript:)"), "HIGH", "Invokes untrusted Windows URI handler"),
    (re.compile(r"(?i)\b(?:netsh(?:\.exe)?\s+interface\s+portproxy\s+add\b|(?:nc|ncat|socat|chisel|plink)(?:\.exe)?\b[^\r\n]*(?:\s-[RLel]|\bEXEC:))"), "HIGH", "Invokes reverse-shell or tunneling listener command"),
    (re.compile(r"(?i)\b(?:sc(?:\.exe)?\s+(?:create|config)\s+[^\r\n]*binpath=|net(?:\.exe)?\s+(?:user\b[^\r\n]*\/add|localgroup\s+administrators\b[^\r\n]*\/add))"), "HIGH", "Creates persistent local account or service binary"),
    (re.compile(r"(?i)(?:169\.254\.169\.254|168\.63\.129\.16|192\.0\.0\.192|100\.100\.100\.200|fd00:ec2::254|metadata\.google\.internal|metadata\.azure\.internal|metadata\.tencentyun\.com)"), "HIGH", "Probes cloud instance metadata (IMDS) endpoint"),
    (re.compile(r"(?i)(?:[\\/]temp[\\/]|appdata[\\/]local[\\/]temp|users[\\/]public[\\/]|[\\/]programdata[\\/])"), "HIGH", "Executes binary from writable temp/public folder"),
    (re.compile(r"(?i)\.(?:bat|vbs|vbe|ps1|cmd|hta)\b"), "MEDIUM", "Runs script interpreter directly on startup"),
)


def scan_registry_run_keys() -> List[Dict[str, str]]:
    """Scan standard and WOW6432Node Windows Run and RunOnce registry hives (read-only)."""
    entries: List[Dict[str, str]] = []
    if winreg is None:
        return entries

    hives = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU_Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU_RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM_Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM_RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM_WOW64_Run"),
    ]

    for root_hive, subkey, label in hives:
        try:
            with winreg.OpenKey(root_hive, subkey, 0, winreg.KEY_READ) as key:
                num_values = winreg.QueryInfoKey(key)[1]
                for idx in range(num_values):
                    val_name, val_data, _ = winreg.EnumValue(key, idx)
                    entries.append({
                        "hive": label,
                        "name": str(val_name),
                        "command": str(val_data),
                    })
        except (OSError, PermissionError) as exc:
            logger.debug("Skipping registry autorun hive %s: %s", label, exc)
            continue

    return entries


def scan_startup_folders() -> List[Dict[str, str]]:
    """Scan user and system startup shortcut directories."""
    entries: List[Dict[str, str]] = []
    folders = [
        os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
        os.path.expandvars(r"%ALLUSERSPROFILE%\Microsoft\Windows\Start Menu\Programs\Startup"),
    ]

    for folder in folders:
        if (
            os.path.isdir(folder)
            and not is_symlink_or_reparse(folder)
            and not has_symlink_or_reparse_ancestor(folder)
        ):
            try:
                for fname in os.listdir(folder):
                    fpath = os.path.join(folder, fname)
                    if is_symlink_or_reparse(fpath) or has_symlink_or_reparse_ancestor(fpath):
                        continue
                    try:
                        st = os.lstat(fpath)
                    except OSError:
                        continue
                    st_mode = getattr(st, "st_mode", 0)
                    if not st_mode or stat_mod.S_ISREG(st_mode):
                        entries.append({
                            "folder": folder,
                            "filename": fname,
                            "path": fpath,
                        })
            except (OSError, PermissionError) as exc:
                logger.debug("Skipping startup folder %s: %s", folder, exc)
                continue

    return entries


_CARET_ESCAPE_RE = re.compile(r"\^([A-Za-z0-9_.:/\\=-])")


def _normalize_obfuscated_command(text: str) -> str:
    """Strip CMD caret (^), empty quotes (\"\"/''), and PowerShell backtick (`) obfuscation escapes safely."""
    if not text:
        return ""
    cleaned = _CARET_ESCAPE_RE.sub(r"\1", text)
    cleaned = re.sub(r"`(.)", r"\1", cleaned)
    return cleaned.replace('""', "").replace("''", "")


def _evaluate_command_risk(command_text: str) -> List[Tuple[str, str]]:
    """Return list of (severity, reason) findings matched in raw or deobfuscated startup command."""
    if not isinstance(command_text, str) or not command_text:
        return []
    normalized = _normalize_obfuscated_command(command_text)
    haystack = command_text if normalized == command_text else f"{command_text}\n{normalized}"
    matches: List[Tuple[str, str]] = []
    for pat, severity, reason in _AUTORUN_RULES:
        if pat.search(haystack):
            matches.append((severity, reason))
    return matches


def execute_autorun_persistence_guard(
    include_startup_folder: bool = True,
    flag_temp_binaries: bool = True,
    registry_override: Optional[List[Dict[str, str]]] = None,
    startup_override: Optional[List[Dict[str, str]]] = None,
) -> Dict[str, Any]:
    """Audit system autoruns and persistence locations for potential anomalies."""
    is_win = platform.system().lower() == "windows"
    registry_items = (
        registry_override
        if registry_override is not None
        else (scan_registry_run_keys() if is_win else [])
    )
    startup_items = (
        startup_override
        if startup_override is not None
        else (scan_startup_folders() if (is_win and include_startup_folder) else [])
    )

    safe_registry = [
        {
            "hive": r.get("hive", ""),
            "name": r.get("name", ""),
            "command": sanitize_command_string(r.get("command", "")),
        }
        for r in registry_items
    ]
    safe_startup = [
        {
            "folder": sanitize_command_string(s.get("folder", "")),
            "filename": s.get("filename", ""),
            "path": sanitize_command_string(s.get("path", "")),
        }
        for s in startup_items
    ]
    suspicious_entries: List[Dict[str, Any]] = []

    if flag_temp_binaries:
        for raw_r, safe_r in zip(registry_items, safe_registry):
            hits = _evaluate_command_risk(raw_r.get("command", ""))
            if hits:
                severity = "HIGH" if any(sev == "HIGH" for sev, _ in hits) else "MEDIUM"
                suspicious_entries.append({
                    "type": "registry",
                    "severity": severity,
                    "entry": safe_r,
                    "reason": "; ".join(reason for _, reason in hits),
                })

        for s in safe_startup:
            fname_lower = s.get("filename", "").lower()
            if fname_lower.endswith((".bat", ".vbs", ".vbe", ".ps1", ".cmd", ".hta")):
                suspicious_entries.append({
                    "type": "startup_folder",
                    "severity": "MEDIUM",
                    "entry": s,
                    "reason": "Executable script in startup folder",
                })

    has_override = registry_override is not None or startup_override is not None
    return {
        "status": "success" if (has_override or is_win) else "unsupported_platform",
        "platform": platform.system(),
        "registry_run_keys_count": len(safe_registry),
        "registry_entries": safe_registry,
        "startup_items_count": len(safe_startup),
        "startup_entries": safe_startup,
        "flagged_suspicious_count": len(suspicious_entries),
        "flagged_entries": suspicious_entries,
    }


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser for autorun persistence guard."""
    parser = argparse.ArgumentParser(
        description="Autorun persistence auditor for Windows registry and startup folders."
    )
    parser.add_argument(
        "--no-startup-folder",
        dest="include_startup_folder",
        action="store_false",
        help="Skip inspection of startup directory shortcuts",
    )
    parser.add_argument(
        "--no-heuristic-flags",
        dest="flag_temp_binaries",
        action="store_false",
        help="Disable heuristic flagging for temp paths and scripts",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for autorun persistence guard."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = execute_autorun_persistence_guard(
            include_startup_folder=args.include_startup_folder,
            flag_temp_binaries=args.flag_temp_binaries,
        )
        print(f"Registry Persistence Entries: {result['registry_run_keys_count']}")
        print(f"Startup Folder Entries: {result['startup_items_count']}")
        print(f"Suspicious Indicators: {result['flagged_suspicious_count']}")
        for item in result["flagged_entries"]:
            print(f"  - [{item['severity']}][{item['type']}] {item['reason']}")
        return 0
    except Exception as exc:
        sys.stderr.write(f"Persistence guard error: {sanitize_command_string(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
