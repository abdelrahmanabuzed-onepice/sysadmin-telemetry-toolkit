"""Temporary file, application cache cleaner, and storage recovery utility."""

import argparse
import os
import shutil
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional

from sysadmin_telemetry.tools._privacy import sanitize_command_string


def _is_reparse_or_symlink(entry: os.DirEntry, stat_info: os.stat_result) -> bool:
    """Detect symlinks or Windows NTFS junctions without traversing them."""
    if entry.is_symlink():
        return True
    file_attrs = getattr(stat_info, "st_file_attributes", 0)
    return bool(file_attrs & 0x400)


def execute_win_turbo_cleaner(
    dry_run: bool = True,
    paths: Optional[List[str]] = None,
    older_than_days: int = 0,
) -> Dict[str, Any]:
    """Scan and clean temporary and cache directories, reporting reclaimed storage."""
    if older_than_days < 0:
        raise ValueError("older_than_days must be >= 0.")

    target_paths: List[str] = []
    if paths:
        target_paths = [os.path.abspath(p) for p in paths if os.path.isdir(p)]
    else:
        # Default standard temporary directories
        candidates = [
            tempfile.gettempdir(),
            os.path.expandvars(r"%LOCALAPPDATA%\Temp"),
            os.path.expandvars(r"%WINDIR%\Temp"),
        ]
        target_paths = list({os.path.abspath(c) for c in candidates if os.path.isdir(c)})

    total_scanned_files = 0
    total_reclaimed_bytes = 0
    deleted_items: List[str] = []
    skipped_items: List[Dict[str, str]] = []
    cutoff_ts = time.time() - (older_than_days * 86400) if older_than_days > 0 else None

    for base_dir in target_paths:
        try:
            with os.scandir(base_dir) as entries:
                for entry in entries:
                    total_scanned_files += 1
                    entry_path = entry.path
                    try:
                        stat = entry.stat(follow_symlinks=False)
                        if cutoff_ts is not None and stat.st_mtime > cutoff_ts:
                            skipped_items.append({"path": entry_path, "reason": "newer_than_cutoff"})
                            continue
                        entry_size = stat.st_size
                        is_link = _is_reparse_or_symlink(entry, stat)
                        if not dry_run:
                            if is_link:
                                if entry.is_dir(follow_symlinks=False):
                                    os.rmdir(entry_path)
                                else:
                                    os.unlink(entry_path)
                            elif entry.is_file(follow_symlinks=False):
                                os.remove(entry_path)
                            elif entry.is_dir(follow_symlinks=False):
                                shutil.rmtree(entry_path, ignore_errors=True)
                        total_reclaimed_bytes += entry_size
                        deleted_items.append(sanitize_command_string(entry_path))
                    except (PermissionError, OSError) as exc:
                        skipped_items.append({"path": sanitize_command_string(entry_path), "reason": sanitize_command_string(str(exc))})
        except (PermissionError, OSError) as exc:
            skipped_items.append({"path": sanitize_command_string(base_dir), "reason": sanitize_command_string(str(exc))})
            continue

    return {
        "status": "success",
        "dry_run": dry_run,
        "scanned_directories": [sanitize_command_string(d) for d in target_paths],
        "total_scanned_items": total_scanned_files,
        "actioned_items_count": len(deleted_items),
        "reclaimed_bytes": total_reclaimed_bytes,
        "reclaimed_mb": round(total_reclaimed_bytes / (1024 * 1024), 2),
        "skipped_items_count": len(skipped_items),
        "sample_actioned": deleted_items[:20],
    }


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser for temporary cleaner."""
    parser = argparse.ArgumentParser(
        description="Temporary file, application cache analyzer, and storage cleaner."
    )
    parser.add_argument(
        "--no-dry-run",
        dest="dry_run",
        action="store_false",
        help="Perform genuine file deletion (defaults to safe dry-run analysis)",
    )
    parser.add_argument(
        "--paths",
        "-p",
        nargs="+",
        help="Custom directories to clean",
    )
    parser.add_argument(
        "--older-than-days",
        type=int,
        default=0,
        help="Only target items unmodified for at least N days (default: 0)",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for temporary cleaner."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = execute_win_turbo_cleaner(
            dry_run=args.dry_run,
            paths=args.paths,
            older_than_days=args.older_than_days,
        )
        mode = "DRY-RUN (Simulated)" if result["dry_run"] else "ACTIVE (Deleted)"
        print(f"Cleaner Mode: {mode}")
        print(f"Scanned Items: {result['total_scanned_items']} across {len(result['scanned_directories'])} directories")
        print(f"Storage Reclaimed: {result['reclaimed_mb']} MB ({result['actioned_items_count']} items)")
        return 0
    except Exception as exc:
        sys.stderr.write(f"Cleaner error: {exc}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
