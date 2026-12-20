"""Temporary file, application cache cleaner, and storage recovery utility."""

import argparse
import os
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple

from sysadmin_telemetry.tools._privacy import (
    has_control_chars,
    has_symlink_or_reparse_ancestor,
    is_symlink_or_reparse,
    sanitize_command_string,
)


def _is_reparse_or_symlink(entry: os.DirEntry, stat_info: os.stat_result) -> bool:
    """Detect symlinks or Windows NTFS junctions without misclassifying benign cloud-sync tags."""
    if entry.is_symlink():
        return True
    file_attrs = getattr(stat_info, "st_file_attributes", 0)
    if file_attrs & 0x400:
        tag = getattr(stat_info, "st_reparse_tag", 0)
        return tag in (0, 0xA0000003, 0xA000000C)
    return False


def _clean_tree_no_reparse(
    dir_path: str,
    *,
    dry_run: bool,
    cutoff_ts: Optional[float],
    skipped_items: List[Dict[str, str]],
) -> Tuple[int, bool, bool]:
    """Clean or preview eligible items inside *dir_path* without crossing reparse points.

    Returns (reclaimed_bytes, actioned_any, kept_any).
    """
    reclaimed = 0
    actioned_any = False
    kept_any = False
    try:
        with os.scandir(dir_path) as sub_entries:
            entries = list(sub_entries)
    except OSError as exc:
        skipped_items.append({"path": sanitize_command_string(dir_path), "reason": sanitize_command_string(str(exc))})
        return 0, False, True

    for child in entries:
        try:
            c_stat = child.stat(follow_symlinks=False)
            is_link = _is_reparse_or_symlink(child, c_stat)
            if is_link:
                if not dry_run:
                    if child.is_dir(follow_symlinks=False):
                        os.rmdir(child.path)
                    else:
                        os.unlink(child.path)
                actioned_any = True
            elif child.is_dir(follow_symlinks=False):
                sub_b, sub_act, sub_kept = _clean_tree_no_reparse(
                    child.path, dry_run=dry_run, cutoff_ts=cutoff_ts, skipped_items=skipped_items
                )
                reclaimed += sub_b
                actioned_any = actioned_any or sub_act
                if sub_kept:
                    kept_any = True
            else:
                if cutoff_ts is not None and c_stat.st_mtime > cutoff_ts:
                    skipped_items.append({"path": sanitize_command_string(child.path), "reason": "newer_than_cutoff"})
                    kept_any = True
                    continue
                if not dry_run:
                    os.unlink(child.path)
                reclaimed += c_stat.st_size
                actioned_any = True
        except OSError as exc:
            kept_any = True
            skipped_items.append({"path": sanitize_command_string(child.path), "reason": sanitize_command_string(str(exc))})
            continue

    if not kept_any:
        if not dry_run:
            try:
                os.rmdir(dir_path)
                actioned_any = True
            except OSError as exc:
                kept_any = True
                skipped_items.append({"path": sanitize_command_string(dir_path), "reason": sanitize_command_string(str(exc))})
        else:
            actioned_any = True
    return reclaimed, actioned_any, kept_any


def _remove_tree_no_reparse(dir_path: str) -> None:
    """Recursively delete a directory tree while never descending into nested symlinks or NTFS junctions."""
    _clean_tree_no_reparse(dir_path, dry_run=False, cutoff_ts=None, skipped_items=[])


def execute_win_turbo_cleaner(
    dry_run: bool = True,
    paths: Optional[List[str]] = None,
    older_than_days: int = 0,
) -> Dict[str, Any]:
    """Scan and clean temporary and cache directories, reporting reclaimed storage."""
    if isinstance(older_than_days, bool) or not isinstance(older_than_days, int) or older_than_days < 0:
        raise ValueError("older_than_days must be a non-negative integer.")

    skipped_items: List[Dict[str, str]] = []
    target_paths: List[str] = []
    if paths is not None:
        if not isinstance(paths, (list, tuple, set)):
            raise ValueError("paths must be a sequence of directory path strings.")
        for p in paths:
            if has_control_chars(p) or not str(p).strip():
                raise ValueError("Invalid empty or control-character cleaner target path.")
            abs_p = os.path.abspath(p)
            if is_symlink_or_reparse(abs_p) or has_symlink_or_reparse_ancestor(abs_p):
                skipped_items.append({"path": sanitize_command_string(abs_p), "reason": "symlink_or_reparse_root"})
                continue
            if os.path.isdir(abs_p):
                target_paths.append(abs_p)
    else:
        # Default standard temporary directories
        candidates = [
            tempfile.gettempdir(),
            os.path.expandvars(r"%LOCALAPPDATA%\Temp"),
            os.path.expandvars(r"%WINDIR%\Temp"),
        ]
        for c in candidates:
            abs_c = os.path.abspath(c)
            if (
                os.path.isdir(abs_c)
                and not is_symlink_or_reparse(abs_c)
                and not has_symlink_or_reparse_ancestor(abs_c)
                and abs_c not in target_paths
            ):
                target_paths.append(abs_c)

    total_scanned_files = 0
    total_reclaimed_bytes = 0
    deleted_items: List[str] = []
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
                            skipped_items.append({"path": sanitize_command_string(entry_path), "reason": "newer_than_cutoff"})
                            continue
                        is_link = _is_reparse_or_symlink(entry, stat)
                        if is_link:
                            if not dry_run:
                                if entry.is_dir(follow_symlinks=False):
                                    os.rmdir(entry_path)
                                else:
                                    os.unlink(entry_path)
                            deleted_items.append(sanitize_command_string(entry_path))
                        elif entry.is_file(follow_symlinks=False):
                            if not dry_run:
                                os.remove(entry_path)
                            total_reclaimed_bytes += stat.st_size
                            deleted_items.append(sanitize_command_string(entry_path))
                        elif entry.is_dir(follow_symlinks=False):
                            sub_b, sub_act, _ = _clean_tree_no_reparse(
                                entry_path,
                                dry_run=dry_run,
                                cutoff_ts=cutoff_ts,
                                skipped_items=skipped_items,
                            )
                            total_reclaimed_bytes += sub_b
                            if sub_act:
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
        sys.stderr.write(f"Cleaner error: {sanitize_command_string(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
