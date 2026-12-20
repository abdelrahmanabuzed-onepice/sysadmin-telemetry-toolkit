# Changelog

All notable changes to this repository are documented in this file.

## [Archived - 2026-12-20]

### Changed
- **Archived & Consolidated (2026 Portfolio Cleanup):** Deprecated this legacy 10-tool Windows sysadmin CLI suite in favor of:
  - `https://github.com/abdelrahmanabuzed-onepice/PCMan`
  - `https://github.com/abdelrahmanabuzed-onepice/windows-forensics-toolkit`

### Fixed
- Hardened `win_turbo_cleaner.py` (while keeping `dry_run=True` default) so `--older-than-days` enforces per-file modification checks inside subdirectories, accurately computes reclaimed bytes, and does not count failed/locked deletions as cleaned.
- Restored the complete 21-line MIT License text (`LICENSE`) replacing the previously truncated 5-line stub.
