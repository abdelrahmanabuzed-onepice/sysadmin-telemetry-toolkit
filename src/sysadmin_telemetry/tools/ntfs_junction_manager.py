"""NTFS directory junction point manager, verifier, and link analyzer."""

import argparse
import os
import platform
import subprocess
import sys
from typing import Any, Dict, List, Optional

from sysadmin_telemetry.tools._privacy import has_control_chars, sanitize_command_string


_UNSAFE_CMD_CHARS = set("\r\n\x00&|^%<>;\"")


def _validate_safe_junction_path(raw_path: str, label: str) -> str:
    """Reject control characters and cmd.exe metacharacters before mklink invocation."""
    if (
        not isinstance(raw_path, str)
        or not raw_path.strip()
        or has_control_chars(raw_path)
        or any(ch in _UNSAFE_CMD_CHARS for ch in raw_path)
    ):
        raise ValueError(f"Rejected {label} path containing forbidden control or shell metacharacters.")
    return os.path.abspath(raw_path)


def create_directory_junction(link_path: str, target_path: str) -> Dict[str, Any]:
    """Create an NTFS directory junction using Windows mklink /J command."""
    try:
        abs_link = _validate_safe_junction_path(link_path, "link_path")
        abs_target = _validate_safe_junction_path(target_path, "target_path")
    except ValueError as exc:
        return {"status": "error", "message": sanitize_command_string(str(exc))}

    if not os.path.isdir(abs_target):
        return {
            "status": "error",
            "message": sanitize_command_string(f"Target directory does not exist: {abs_target}"),
        }
    if os.path.lexists(abs_link):
        return {
            "status": "error",
            "message": sanitize_command_string(f"Link path already exists: {abs_link}"),
        }

    is_win = platform.system().lower() == "windows"
    if is_win:
        cmd = ["cmd.exe", "/c", "mklink", "/J", abs_link, abs_target]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10)
            success = res.returncode == 0 and os.path.exists(abs_link)
            return {
                "status": "success" if success else "failed",
                "link": sanitize_command_string(abs_link),
                "target": sanitize_command_string(abs_target),
                "stdout": sanitize_command_string(res.stdout.strip()),
                "stderr": sanitize_command_string(res.stderr.strip()),
                "exit_code": res.returncode,
            }
        except Exception as exc:
            return {"status": "error", "message": sanitize_command_string(str(exc))}
    else:
        # Cross-platform symlink fallback
        try:
            os.symlink(abs_target, abs_link, target_is_directory=True)
            return {
                "status": "success",
                "link": sanitize_command_string(abs_link),
                "target": sanitize_command_string(abs_target),
                "note": "Created directory symlink on POSIX platform",
            }
        except Exception as exc:
            return {"status": "error", "message": sanitize_command_string(str(exc))}


def list_junctions_in_directory(root_dir: str) -> List[Dict[str, str]]:
    """Scan a folder to discover NTFS junctions or directory symlinks."""
    results: List[Dict[str, str]] = []
    abs_root = os.path.abspath(root_dir)

    try:
        with os.scandir(abs_root) as entries:
            for entry in entries:
                try:
                    is_junction = False
                    # A directory symlink is a link on every platform, and
                    # is_dir(follow_symlinks=False) is False for it, so the link check has
                    # to come first or the entry is skipped entirely.
                    if entry.is_symlink():
                        # Follow the link: only links that resolve to a directory are
                        # junctions/directory symlinks. A file symlink is not one.
                        is_junction = entry.is_dir()
                    elif entry.is_dir(follow_symlinks=False):
                        stat_info = entry.stat(follow_symlinks=False)
                        # Check reparse point flag on Windows if available (st_file_attributes)
                        if hasattr(stat_info, "st_file_attributes") and (stat_info.st_file_attributes & 0x400):
                            reparse_tag = getattr(stat_info, "st_reparse_tag", 0)
                            is_junction = reparse_tag in (0, 0xA0000003, 0xA000000C)

                    if is_junction:
                        target = ""
                        try:
                            target = os.readlink(entry.path)
                        except OSError:
                            pass
                        results.append({
                            "name": entry.name,
                            "path": sanitize_command_string(entry.path),
                            "target": sanitize_command_string(target),
                        })
                except (OSError, PermissionError):
                    continue
    except (OSError, PermissionError):
        pass

    return results


def execute_ntfs_junction_manager(
    action: str = "list",
    link_path: Optional[str] = None,
    target_path: Optional[str] = None,
    scan_dir: str = ".",
) -> Dict[str, Any]:
    """Execute NTFS directory junction operations (create, list, verify)."""
    if action == "create":
        if not link_path or not target_path:
            return {"status": "error", "message": "Both link_path and target_path are required to create a junction"}
        return create_directory_junction(link_path, target_path)

    elif action == "verify":
        if not isinstance(link_path, str) or not link_path.strip() or has_control_chars(link_path):
            return {"status": "error", "message": "link_path must be a clean string without control characters"}
        abs_link = os.path.abspath(link_path)
        exists = os.path.exists(abs_link)
        is_dir = os.path.isdir(abs_link)
        return {
            "status": "success",
            "path": sanitize_command_string(abs_link),
            "exists": exists,
            "is_directory": is_dir,
        }

    elif action == "list":
        if not isinstance(scan_dir, str) or not scan_dir.strip() or has_control_chars(scan_dir):
            return {"status": "error", "message": "scan_dir must be a clean string without control characters"}
        junctions = list_junctions_in_directory(scan_dir)
        return {
            "status": "success",
            "scan_dir": sanitize_command_string(os.path.abspath(scan_dir)),
            "junctions_found": len(junctions),
            "junctions": junctions,
        }
    else:
        return {
            "status": "error",
            "message": f"Unsupported action: {action!r}. Choose 'list', 'create', or 'verify'.",
        }


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser for junction manager."""
    parser = argparse.ArgumentParser(
        description="NTFS directory junction creator, inspector, and verifier."
    )
    parser.add_argument(
        "--action",
        "-a",
        choices=["list", "create", "verify"],
        default="list",
        help="Action to perform (default: list)",
    )
    parser.add_argument("--link", "-l", help="Junction link path (for create/verify)")
    parser.add_argument("--target", "-t", help="Target real directory (for create)")
    parser.add_argument("--dir", "-d", default=".", help="Directory to scan for junctions")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for NTFS junction manager."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = execute_ntfs_junction_manager(
            action=args.action,
            link_path=args.link,
            target_path=args.target,
            scan_dir=args.dir,
        )
        if args.action == "create":
            print(f"Junction creation: {result.get('status')} -> {result.get('link')}")
        elif args.action == "verify":
            print(f"Verified: {result.get('path')} (Exists: {result.get('exists')})")
        else:
            print(f"Scanned {result.get('scan_dir')}: Found {result.get('junctions_found')} junction(s)")
        return 0
    except Exception as exc:
        sys.stderr.write(f"Junction manager error: {sanitize_command_string(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
