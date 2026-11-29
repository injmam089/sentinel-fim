# Sentinel FIM — Phase 4 Implementation Report

**Phase:** Phase 4 — Change Detection Engine
**Date:** 2026-11-29
**Completion Status:** **COMPLETE** (awaiting explicit user approval before starting Phase 5)

---

## 1. Implementation Summary

Implemented the Sentinel FIM File Change Detection Engine (`sentinel_fim/detection/engine.py`, `sentinel_fim/detection/models.py`), SQLite detection event persistence (`sentinel_fim/storage/events.py`), full CLI `scan` integration (`sentinel_fim/cli.py`), documentation (`docs/CHANGE_DETECTION.md`), and automated test coverage (`tests/test_detection.py`).

- **Phase 5+ subsystems remain untouched:** `sentinel_fim/monitoring/`, `sentinel_fim/alerts/`, and `sentinel_fim/reporting/` remain placeholder packages.
- **No automatic baseline mutation or remediation:** Monitored files are never modified, and baselines are never updated automatically.
- **Git untouched:** No Git commits, merges, pushes, or branch changes were performed.

---

## 2. Files Created & Modified

### Created Files
- `sentinel_fim/detection/models.py` — `DetectionEventType`, `DetectionSeverity`, `DetectionEvent`, `DetectionStatistics`, and `DetectionReport` models.
- `sentinel_fim/detection/engine.py` — `ChangeDetectionEngine` implementing verified-baseline comparison, change classification, conservative rename/ambiguity correlation, and `INCONCLUSIVE` protection against false deletion alerts.
- `sentinel_fim/storage/events.py` — SQLite `DetectionEventStore`, `DetectionRunRecord`, and `StoredDetectionEvent` storing `detection_runs` and `detection_events`.
- `docs/CHANGE_DETECTION.md` — Detection algorithm, event classifications, rename limitations, inconclusive handling, CLI exit codes, and security limitations.
- `tests/test_detection.py` — 11 comprehensive tests covering unchanged, modified, deleted, created, simultaneous changes, duplicates, likely/ambiguous renames, inaccessible files/dirs, incomplete scans, concurrent mid-hash modification, tampered/unverified baselines, empty baseline/dir, boundary violations, SQLite storage, and CLI `scan`.
- `PHASE_4_IMPLEMENTATION_REPORT.md` — This completion report.

### Modified Files
- `sentinel_fim/detection/__init__.py` — Exported `ChangeDetectionEngine` and detection models.
- `sentinel_fim/storage/__init__.py` — Exported `DetectionEventStore`, `DetectionRunRecord`, and `StoredDetectionEvent`.
- `sentinel_fim/cli.py` — Replaced the Phase 1 `scan` placeholder with the full `scan` command (`--path`, `--config`, `--baseline-file`, `--key-file`, `--env-var`, `--audit-db`, `--include-unchanged`, `--no-save`, `--json`, and scan flags) and updated `status`.
- `tests/test_foundation.py` — Updated `test_unimplemented_commands_fail_safely` to `["monitor", "report"]`.
- `docs/PROJECT_STRUCTURE.md` — Updated project tree and module responsibilities through Phase 4.

---

## 3. Detection Architecture

1. **Pre-Comparison Verification (`BaselineManager` Integration):** `ChangeDetectionEngine.detect` enforces `verification.verified is True` and `verification.document is not None` (`detect_from_baseline_file` calls `BaselineManager.verify_and_load` directly), raising `BaselineVerificationError` on tampered, unsigned, or missing baselines.
2. **Normalized Multi-Root Keying:** Baseline and scanned records are indexed by normalized `(root_path, relative_path)` pairs so multiple monitored directories with overlapping relative filenames never collide.
3. **5-Pass Evaluation:**
   - **Pass 1:** Compare each baseline entry against scanned files (`UNCHANGED`, `MODIFIED`, duplicate collision `INCONCLUSIVE`), then check missing entries against `ScanError` coverage (exact file, parent directory, or root) and `scan_result.roots` coverage before placing genuinely missing entries into deleted candidates.
   - **Pass 2:** Identify unbaselined scanned files as created candidates.
   - **Pass 3:** Correlate non-empty (`size_bytes > 0`) deleted and created candidates by SHA-256 into `LIKELY_RENAMED` or `RENAME_CANDIDATE`.
   - **Pass 4:** Emit remaining `DELETED` and `CREATED` events.
   - **Pass 5:** Surface any unmatched scan errors (such as unreadable newly created files or boundary violations) as `INCONCLUSIVE`.
4. **SQLite Persistence:** `DetectionEventStore` records summary statistics in `detection_runs` and non-unchanged events (configurable via `include_unchanged`) in `detection_events` without modifying baseline files.

---

## 4. Event Classifications

| Classification | Description | Severity |
| :--- | :--- | :--- |
| `unchanged` | Path present in both baseline and scan with identical SHA-256 | `info` |
| `created` | File present in scan, absent from baseline | `low` |
| `likely_renamed` | Unique non-empty 1-to-1 SHA-256 match between deleted and created files | `low` |
| `rename_candidate` | Ambiguous duplicate-hash correlation recorded without claiming certainty | `low` |
| `deleted` | Confirmed missing from a complete error-free scan of its root | `medium` |
| `modified` | Present in both baseline and scan with differing SHA-256 | `medium` |
| `inconclusive` | Permission failure, mid-hash modification, unscanned root, or boundary/scan error | `medium` |

Statistics maintain internal consistency:
- `total_baseline_entries == unchanged_files + modified_files + deleted_files + likely_renamed_files + inconclusive_baseline_entries`
- `total_scanned_files == unchanged_files + modified_files + created_files + likely_renamed_files`

---

## 5. Rename Detection Approach

- Correlates non-empty (`size_bytes > 0`) deleted and created files by SHA-256 digest only.
- Classifies as `LIKELY_RENAMED` (`heuristic_unique_sha256_match`) **only** when there is exactly 1 deleted candidate, 1 created candidate, and the SHA-256 digest does not also appear in existing `UNCHANGED` or `MODIFIED` files.
- When multiple files share identical contents (`2` deleted + `1` or `2` created, or an unchanged duplicate exists on disk), emits `RENAME_CANDIDATE` (`ambiguous_duplicate_sha256_match`) **and** retains the individual `DELETED` and `CREATED` events annotated with candidate paths.
- 0-byte empty files are never paired as renames.

---

## 6. Security Considerations

- **No Untrusted Baseline Comparison:** Refuses all comparison when HMAC verification or schema validation fails.
- **False-Deletion Prevention:** Inaccessible files, unreadable subdirectories (`os.scandir` `PermissionError`), concurrent mid-hash changes (`changed_during_hash`), missing/unmounted roots, and unscanned baseline roots in partial scans map to `INCONCLUSIVE`, never `DELETED`.
- **No Secret Exposure & No File Mutation:** HMAC secrets never appear in events, CLI output, or SQLite tables; monitored files and baselines remain unmodified during `scan`.

---

## 7. CLI Examples

```powershell
# Scan using paths from verified baseline or config
python main.py scan --path ./monitored

# Emit structured JSON output
python main.py scan --path ./monitored --json

# Scan using configuration file
python main.py scan --config config/config.example.json
```

Exit codes: `0` (verified clean, no findings), `2` (verified baseline with changes/inconclusive/errors detected), `1` (baseline verification failed or runtime/config error).

---

## 8. Actual Test Results

Executed after the final code edit using `D:\SENTINEL FIM\.venv\Scripts\python.exe` (Python `3.15.2`):

- **Dependency Health Check (`python -m pip check`):** `No broken requirements found.` (exit code `0`)
- **Full Pytest Suite (`python -m pytest -ra`):** **93 passed in 2.16s** (exit code `0`, 0 failed, 0 skipped)
  - `tests/test_foundation.py`: 37 passed
  - `tests/test_hasher.py`: 19 passed
  - `tests/test_scanner.py`: 14 passed
  - `tests/test_baseline_integrity.py`: 4 passed
  - `tests/test_baseline.py`: 8 passed
  - `tests/test_detection.py`: 11 passed

### Live CLI Verification Results
- `main.py --help` & `main.py scan --help` → exit code `0`
- `baseline create --path <temp_monitored> --init-key` → exit code `0` (3 entries)
- Unchanged `scan` → exit code `0`, `Unchanged: 3 | Modified: 0 | Deleted: 0 | Created: 0`
- Modified + deleted + created `scan` → exit code `2`, reported `[MODIFIED] mod.txt`, `[DELETED] del.txt`, `[CREATED] new.txt`, `Unchanged: 1 | Modified: 1 | Deleted: 1 | Created: 1`, stored 3 events in `detection_events`
- Tampered `baseline.json` + `scan` → exit code `1`, `Refused comparison: baseline verification failed (invalid_signature)`
- Inaccessible file/dir & concurrent change handling verified in `tests/test_detection.py` (`test_inaccessible_files_and_dirs_marked_inconclusive_not_deleted` and `test_concurrent_filesystem_change_during_scan_yields_inconclusive`).

---

## 9. Known Limitations

1. **Post-Hoc Snapshot Comparison Only:** Rename correlation relies on SHA-256 snapshots without live OS kernel move/rename events (real-time Watchdog monitoring belongs to Phase 5).
2. **Renamed + Modified Files:** Simultaneous rename and edit changes a file's SHA-256, producing `DELETED` + `CREATED` rather than `LIKELY_RENAMED`.
3. **Transient Changes Between Scans:** Changes created and reverted entirely between manual `scan` runs are invisible until Phase 5 real-time monitoring is implemented.
4. **Local Key Trust Boundary:** Authenticity guarantees depend on keeping the external HMAC key secure on the host.

---

## 10. Phase Completion Status

**Phase 4 is COMPLETE.** All Phase 4 requirements, SQLite integration, CLI integration, documentation, and verification checks passed (93/93 tests passing, 0 failed, 0 skipped). Stopping here and awaiting explicit user approval before beginning **Phase 5 (Real-Time Monitoring)**.
