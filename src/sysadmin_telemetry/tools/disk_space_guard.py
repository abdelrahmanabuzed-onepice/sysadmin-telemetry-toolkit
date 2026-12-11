"""Disk space utilization guard, large file identifier, and SHA-256 duplicate finder."""

import argparse
import hashlib
import math
import os
import shutil
import stat as stat_mod
import sys
from typing import Any, Dict, List, Optional

from sysadmin_telemetry.tools._privacy import (
    has_control_chars,
    has_symlink_or_reparse_ancestor,
    is_symlink_or_reparse,
    sanitize_command_string,
    verify_open_regular_handle,
    verify_regular_file_lstat,
)


def _is_reparse_or_symlink_path(full_path: str) -> bool:
    """Return True if *full_path* is a symlink or NTFS junction/reparse point."""
    return is_symlink_or_reparse(full_path)


def hash_file_sha256(path: str, chunk_size: int = 65536) -> Optional[str]:
    """Compute SHA-256 hash of a regular, non-symlink file efficiently in streaming chunks."""
    if _is_reparse_or_symlink_path(path) or has_symlink_or_reparse_ancestor(path):
        return None
    hasher = hashlib.sha256()
    try:
        pre_stat = verify_regular_file_lstat(path)
        with open(path, "rb") as f:
            verify_open_regular_handle(path, f, pre_stat)
            while chunk := f.read(chunk_size):
                hasher.update(chunk)
        return hasher.hexdigest()
    except (OSError, PermissionError, ValueError):
        return None


def execute_disk_space_guard(
    target_path: str = ".",
    size_threshold_mb: float = 100.0,
    find_duplicates: bool = True,
    max_scan_depth: int = 5,
) -> Dict[str, Any]:
    """Scan disk mounts, detect high-capacity files exceeding threshold, and locate duplicates."""
    if (
        isinstance(size_threshold_mb, bool)
        or not isinstance(size_threshold_mb, (int, float))
        or not math.isfinite(size_threshold_mb)
        or size_threshold_mb < 0
    ):
        raise ValueError(f"size_threshold_mb must be a non-negative finite number: {size_threshold_mb!r}")
    if not isinstance(target_path, str) or not target_path.strip() or has_control_chars(target_path):
        raise ValueError("target_path must be a non-empty valid directory path without control characters.")
    if isinstance(max_scan_depth, bool) or not isinstance(max_scan_depth, int) or max_scan_depth < 0 or max_scan_depth > 64:
        raise ValueError(f"max_scan_depth must be an integer between 0 and 64: {max_scan_depth!r}")

    target_dir = os.path.abspath(target_path)
    if _is_reparse_or_symlink_path(target_dir) or has_symlink_or_reparse_ancestor(target_dir):
        raise ValueError(sanitize_command_string(f"Refusing symlink/reparse root directory: {target_dir}"))
    if not os.path.isdir(target_dir):
        raise FileNotFoundError(sanitize_command_string(f"Target directory not found: {target_dir}"))
    threshold_bytes = int(size_threshold_mb * 1024 * 1024)

    total_b, used_b, free_b = shutil.disk_usage(target_dir)
    disk_metrics = {
        "mount_path": sanitize_command_string(target_dir),
        "total_gb": round(total_b / (1024**3), 2),
        "used_gb": round(used_b / (1024**3), 2),
        "free_gb": round(free_b / (1024**3), 2),
        "used_percent": round((used_b / total_b) * 100, 2) if total_b else 0,
    }

    large_files: List[Dict[str, Any]] = []
    size_groups: Dict[int, List[str]] = {}

    target_depth = target_dir.rstrip(os.path.sep).count(os.path.sep)

    for root, dirs, files in os.walk(target_dir, followlinks=False):
        current_depth = root.rstrip(os.path.sep).count(os.path.sep) - target_depth
        if current_depth >= max_scan_depth:
            dirs[:] = []
        else:
            dirs[:] = [d for d in dirs if not _is_reparse_or_symlink_path(os.path.join(root, d))]
        if current_depth > max_scan_depth:
            continue

        for fname in files:
            fpath = os.path.join(root, fname)
            try:
                if _is_reparse_or_symlink_path(fpath):
                    continue
                stat_info = os.lstat(fpath)
                st_mode = getattr(stat_info, "st_mode", 0)
                if st_mode and not stat_mod.S_ISREG(st_mode):
                    continue
                fsize = stat_info.st_size
                if fsize >= threshold_bytes:
                    large_files.append({
                        "path": sanitize_command_string(fpath),
                        "size_bytes": fsize,
                        "size_mb": round(fsize / (1024 * 1024), 2),
                    })

                if find_duplicates and fsize > 1024:
                    size_groups.setdefault(fsize, []).append(fpath)
            except (OSError, PermissionError):
                continue

    duplicate_sets: List[Dict[str, Any]] = []
    if find_duplicates:
        for size, candidates in size_groups.items():
            if len(candidates) < 2:
                continue
            hashes: Dict[str, List[str]] = {}
            for cand in candidates:
                if _is_reparse_or_symlink_path(cand) or has_symlink_or_reparse_ancestor(cand):
                    continue
                cand_hash = hash_file_sha256(cand)
                if cand_hash:
                    hashes.setdefault(cand_hash, []).append(cand)
            for hval, match_list in hashes.items():
                if len(match_list) > 1:
                    duplicate_sets.append({
                        "sha256": hval,
                        "size_bytes": size,
                        "files": [sanitize_command_string(m) for m in match_list],
                        "wasted_bytes": size * (len(match_list) - 1),
                    })

    large_files.sort(key=lambda x: x["size_bytes"], reverse=True)

    return {
        "status": "success",
        "mount": disk_metrics,
        "large_files_count": len(large_files),
        "large_files": large_files[:50],
        "duplicate_sets_count": len(duplicate_sets),
        "duplicate_sets": duplicate_sets[:25],
    }


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser for disk space guard."""
    parser = argparse.ArgumentParser(
        description="Disk space usage analyzer, large file detector, and duplicate finder."
    )
    parser.add_argument("--path", "-p", default=".", help="Root directory to scan (default: current directory)")
    parser.add_argument(
        "--threshold-mb",
        "-t",
        type=float,
        default=100.0,
        help="Size threshold in megabytes to flag files (default: 100.0 MB)",
    )
    parser.add_argument(
        "--no-duplicates",
        dest="find_duplicates",
        action="store_false",
        help="Skip SHA-256 duplicate scanning",
    )
    parser.add_argument(
        "--depth",
        "-d",
        type=int,
        default=5,
        help="Maximum folder traversal depth (default: 5)",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for disk space guard."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = execute_disk_space_guard(
            target_path=args.path,
            size_threshold_mb=args.threshold_mb,
            find_duplicates=args.find_duplicates,
            max_scan_depth=args.depth,
        )
        mount = result["mount"]
        print(f"Mount: {mount['mount_path']} | Used: {mount['used_gb']}GB ({mount['used_percent']}%) | Free: {mount['free_gb']}GB")
        print(f"Large files (> {args.threshold_mb}MB): {result['large_files_count']}")
        print(f"Duplicate file clusters detected: {result['duplicate_sets_count']}")
        return 0
    except Exception as exc:
        sys.stderr.write(f"Disk guard error: {sanitize_command_string(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
