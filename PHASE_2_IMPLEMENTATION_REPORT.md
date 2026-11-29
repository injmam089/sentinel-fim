# Sentinel FIM — Phase 2 Implementation Report

**Phase:** Phase 2 — Cryptographic Hashing Engine
**Date:** 2026-11-29
**Completion Status:** **COMPLETE** (awaiting user approval before starting Phase 3)

---

## 1. Objective & Scope Compliance

Implemented a read-only, bounded-memory SHA-256 cryptographic hashing engine, file metadata models, and safe multi-path directory scanner per `SENTINEL_FIM_MASTER_REQUIREMENTS.md`.

- **No Phase 3+ functionality implemented:** Baseline creation/HMAC persistence (`sentinel_fim/baseline/`), change detection (`sentinel_fim/detection/`), Watchdog monitoring (`sentinel_fim/monitoring/`), alerts (`sentinel_fim/alerts/`), SQLite storage (`sentinel_fim/storage/`), and reporting (`sentinel_fim/reporting/`) remain placeholder packages.
- **Git untouched:** No Git commits, merges, pushes, or branch changes were performed.

---

## 2. Files Created & Modified

### Created Files
- `sentinel_fim/crypto/hasher.py` — SHA-256 chunked hashing engine (`hash_file`, `compute_sha256`, `HashResult`, `HashStatus`, `HASH_ALGORITHM = "sha256"`, `DEFAULT_CHUNK_SIZE = 65_536`).
- `sentinel_fim/core/models.py` — Domain dataclasses (`FileMetadata`, `ScanError`, `ScanStatistics`, `ScanResult`) with JSON-friendly `to_dict()` serialization.
- `sentinel_fim/core/scanner.py` — Multi-path `DirectoryScanner`, `ExclusionRules`, `scan_paths`, and `load_scanner_settings_from_config`.
- `docs/HASHING_AND_SCANNING.md` — Technical documentation covering hashing architecture, scanner behavior, error handling, security limitations, and usage examples.
- `tests/test_hasher.py` — Unit and edge-case tests for SHA-256 hashing (20 test cases).
- `tests/test_scanner.py` — Unit and integration tests for scanning, metadata, exclusions, boundaries, symlinks/junctions, and CLI `hash` command (13 test cases).
- `PHASE_2_IMPLEMENTATION_REPORT.md` — This implementation report.

### Modified Files
- `sentinel_fim/crypto/__init__.py` — Exported `DEFAULT_CHUNK_SIZE`, `HASH_ALGORITHM`, `HashResult`, `HashStatus`, `compute_sha256`, and `hash_file`.
- `sentinel_fim/core/__init__.py` — Exported `DirectoryScanner`, `ExclusionRules`, `FileMetadata`, `ScanError`, `ScanResult`, `ScanStatistics`, `load_scanner_settings_from_config`, and `scan_paths`.
- `sentinel_fim/cli.py` — Added `hash` subcommand (`--no-recursive`, `--follow-symlinks`, `--exclude-dir`, `--exclude-ext`, `--exclude-pattern`, `--chunk-size`, `--json`, and `--config` integration) while preserving all Phase 1 behavior (`status`, `--help`, `--version`, and Phase 3–6 placeholders).
- `docs/PROJECT_STRUCTURE.md` — Updated directory tree and module responsibility table for Phase 2.

---

## 3. Implemented Capabilities & Security Controls

### SHA-256 Engine (`sentinel_fim/crypto/hasher.py`)
- Uses `hashlib.sha256()` exclusively; reads strictly in read-only binary mode (`"rb"`) using configurable `chunk_size` (default `65,536` bytes).
- Uses `os.O_NOFOLLOW` when available on POSIX and `follow_symlinks=False`.
- Performs pre-read `lstat`/`stat`, open file-descriptor `os.fstat` verification, `bytes_read` tracking, and post-read `fstat`/`lstat` verification to detect mid-hash modifications, size/timestamp drift, replacements, or deletions (`HashStatus.CHANGED_DURING_HASH`).
- Safely handles missing files (`MISSING`), directories/special files (`NOT_REGULAR_FILE`), permission failures (`PERMISSION_DENIED`), symlinks (`SKIPPED_SYMLINK`), and I/O errors (`IO_ERROR`) without modifying target files or swallowing unexpected programming bugs.

### Metadata & Directory Scanner (`sentinel_fim/core/models.py`, `sentinel_fim/core/scanner.py`)
- Captures `absolute_path`, POSIX `relative_path`, `root_path`, `size_bytes`, `modified_timestamp`, UTC `modified_iso`, `sha256`, `file_type`, and lowercase `extension` without collecting file contents.
- Supports single files, single/multiple directories, empty directories, recursive and non-recursive traversal, directory/extension/glob `ExclusionRules`, and canonical path deduplication across overlapping roots (`duplicates_skipped`).
- Skips symlinks and Windows NTFS junctions by default (`follow_symlinks=False`) and enforces strict root containment (`is_relative_to`) plus optional `allowed_boundaries` to block path traversal and boundary-escaping links (`outside_boundary`).

---

## 4. Verification & Actual Test Results

All checks were executed after the final code edit using `D:\SENTINEL FIM\.venv\Scripts\python.exe` (Python `3.15.2`):

### Pytest Suite
- Command: `D:\SENTINEL FIM\.venv\Scripts\python.exe -m pytest -ra`
- Result: **71 passed in 0.79s** (exit code `0`, 0 failed, 0 skipped)
  - `tests/test_foundation.py`: 38 passed (all Phase 1 regression tests preserved)
  - `tests/test_hasher.py`: 20 passed (NIST SHA-256 vectors including empty/1M `'a'`, 0-byte files, small/binary files, 5 MiB chunked-read spy test, Unicode paths, missing files, non-regular targets, permission errors, symlinks skipped, mid-hash modification/deletion detection, invalid `chunk_size`/NUL path validation)
  - `tests/test_scanner.py`: 13 passed (single-file metadata & no-content check, recursive vs non-recursive, empty dir, multiple & overlapping roots deduplication, directory/extension/pattern exclusions, missing/permission errors resilience, symlink/junction & boundary enforcement, path traversal rejection, file immutability check, `config.example.json` loader, CLI `hash` text/JSON/config/error cases)

### CLI Verification
- `main.py --help` → exit code `0`, lists `status`, `hash`, `baseline`, `scan`, `monitor`, `report`.
- `main.py status --config "d:\SENTINEL FIM\config\config.example.json"` → exit code `0`, reports Phase 2 capabilities built on Phase 1 foundation and `(found)` config status.
- `main.py hash "d:\SENTINEL FIM\config" --json` → exit code `0`, hashed `config.example.json` (`1200` bytes, SHA-256 `de6ad6e044166388ac68fc12763142fbe12c372610a902a259321e3a1015527e`, `0` errors).
- `main.py hash "d:\SENTINEL FIM\config"` → exit code `0`, printed digest, size, and summary (`Scanned roots: 1/1 | Hashed: 1 (1200 bytes) | Errors: 0`).

---

## 5. Issues Encountered & Security Limitations

1. **Unprivileged Windows Symlink / Junction Creation:** Creating native NTFS symlinks (`WinError 1314`) and directory junctions (`mklink /J` access denied) is restricted in the unprivileged Windows test environment. Resolved in tests by exercising `hash_file` and `DirectoryScanner` symlink/junction and boundary-escape branches via controlled `lstat` / `os.scandir` / `_is_junction` fixtures so all symlink/boundary code paths execute with zero skipped tests.
2. **File Deletion While Handle Is Open on Windows:** Initial `test_detects_file_deleted_during_hashing` closed a wrapped stream early, causing a `ValueError: read of closed file` on the next loop iteration. Updated the test to simulate post-read deletion via `_stat_target`, verifying `CHANGED_DURING_HASH` handling deterministically across platforms.
3. **Documented Security Limitations:** See `docs/HASHING_AND_SCANNING.md` Section 5 (Windows lack of `O_NOFOLLOW`, metadata-preserving stealth overwrite limits during single-pass read, exclusive Windows locks, and Phase 3–6 features intentionally absent).

---

## 6. Remaining Tasks (Phases 3–8)

- **Phase 3:** Baseline Management (creation, storage, separate HMAC-SHA-256 secret signing & integrity verification, audited baseline updates)
- **Phase 4:** Change Detection Engine
- **Phase 5:** Real-Time Monitoring (Watchdog + periodic scans)
- **Phase 6:** Alerts and Reporting (event classification, SQLite storage, JSON/CSV/Markdown reports)
- **Phase 7:** Security Hardening and Testing
- **Phase 8:** Final Audit and Documentation

---

## 7. Phase 2 Completion Status

**Phase 2 is COMPLETE.** All requirements and verification checks passed with 71/71 tests passing and zero skipped tests. Stopping here and awaiting explicit user approval before starting Phase 3.
