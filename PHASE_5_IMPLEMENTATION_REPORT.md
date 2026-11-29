# Sentinel FIM — Phase 5 Implementation Report

**Phase:** Phase 5 — Real-Time Monitoring Engine
**Date:** 2026-11-29
**Completion Status:** **COMPLETE** (awaiting explicit user approval before starting Phase 6)

---

## 1. Implementation Summary

Implemented the Sentinel FIM Real-Time Monitoring Engine using Python Watchdog (`watchdog==7.1.1`), integrating seamlessly with the existing `DirectoryScanner`, `BaselineManager`, `ChangeDetectionEngine`, and SQLite `DetectionEventStore` / `BaselineAuditStore`.

- **Phase 6+ subsystems remain untouched:** `sentinel_fim/alerts/` and `sentinel_fim/reporting/` remain placeholder packages; no email notifications, desktop notifications, or automatic remediation were added.
- **No automatic baseline updates & no monitored file modifications.**
- **Git untouched:** No Git commits, merges, pushes, or branch changes were performed.

---

## 2. Files Created & Modified

### Created Files
- `sentinel_fim/monitoring/watcher.py` — `DirectoryWatcher`, `WatchedTarget`, `RawFilesystemEvent`, `validate_watch_target`, and `_SentinelWatchdogHandler`.
- `sentinel_fim/monitoring/processor.py` — `EventProcessor`, `_PendingRootBatch`, and `ProcessorMetrics` implementing bounded queueing, debouncing, overflow rescanning, and verified comparison.
- `sentinel_fim/monitoring/scheduler.py` — `ScheduledScanRunner` and `SchedulerMetrics` implementing non-overlapping periodic full scans across all monitored roots.
- `sentinel_fim/monitoring/controller.py` — `MonitoringController`, `MonitoringConfig`, and `MonitoringHealthStatus` orchestrating startup, health monitoring, and graceful shutdown.
- `docs/REAL_TIME_MONITORING.md` — Comprehensive documentation of monitoring architecture, Watchdog lifecycle, queue & debouncing, scheduler, thread safety, error handling, platform/security limitations, and CLI usage.
- `tests/test_monitoring.py` — 8 comprehensive deterministic tests covering Watchdog startup/shutdown, create/modify/rename/delete/recursive events, multi-root scoped checks, debouncing & atomic `.tmp -> target` preservation, queue overload rescan, scheduled scans & overlap prevention, tampered baseline/missing root startup refusal, concurrent mid-hash changes, observer failure recovery, SQLite persistence, and CLI `monitor` behavior.
- `PHASE_5_IMPLEMENTATION_REPORT.md` — This completion report.

### Modified Files
- `sentinel_fim/monitoring/__init__.py` — Exported all monitoring classes, configs, metrics, and exceptions.
- `sentinel_fim/core/config.py` — Added `periodic_scan_interval_seconds` parsing/validation to `RuntimeSettings`.
- `sentinel_fim/detection/engine.py` — Added optional `scoped_roots` parameter to `ChangeDetectionEngine.detect` so Watchdog root-triggered checks evaluate the affected root without raising false `inconclusive_root_not_scanned` for sibling roots.
- `sentinel_fim/storage/audit.py` — Added `threading.RLock` synchronization around SQLite operations.
- `sentinel_fim/storage/events.py` — Added `threading.RLock` synchronization plus `monitoring_sessions` and `monitoring_activity` tables (`start_monitoring_session`, `finish_monitoring_session`, `record_monitoring_activity`, `list_monitoring_sessions`, `list_monitoring_activity`).
- `sentinel_fim/storage/__init__.py` — Exported `MonitoringSessionRecord` and `MonitoringActivityRecord`.
- `sentinel_fim/cli.py` — Replaced the Phase 1 `monitor` placeholder with the full `monitor` command (`--path`, `--config`, `--baseline-file`, `--key-file`, `--env-var`, `--audit-db`, `--interval`, `--debounce`, `--max-queue-size`, `--initial-scan`, `--duration`, `--json`, scan flags, Ctrl+C handling) and updated `status`.
- `tests/test_foundation.py` — Updated `test_unimplemented_commands_fail_safely` to `["report"]`.
- `docs/PROJECT_STRUCTURE.md` — Updated project tree and module responsibilities through Phase 5.

---

## 3. Watchdog Architecture

- `DirectoryWatcher` uses `watchdog.observers.Observer`, resolving to `WindowsApiObserver` (`ReadDirectoryChangesW`) on Windows and `InotifyObserver` on Linux (with optional `observer_factory` injection for testing).
- Supports multiple recursive/non-recursive directory roots and single-file roots (scheduling the parent directory non-recursively and filtering strictly to the target file).
- Filters `ExclusionRules`, internal Sentinel FIM artifacts (baseline, `.sig`, SQLite DB + journal/WAL/SHM, key file, log file), and `follow_symlinks=False` symlinks/NTFS junctions early inside `_SentinelWatchdogHandler`, while preserving atomic temp-file replacement moves (`excluded.tmp -> tracked.txt`).

---

## 4. Event Queue Implementation

- Watchdog callbacks enqueue `RawFilesystemEvent` records non-blockingly (`queue.put_nowait`) into a bounded `queue.Queue(maxsize=max_queue_size)`.
- On `queue.Full`, `EventProcessor` increments `events_dropped`, logs `queue_dropped` (`queue_overload`) to SQLite `monitoring_activity`, notifies `on_error`, and sets `_overflow_rescan_needed` so all monitored roots undergo full reconciliation once the worker drains the queue.

---

## 5. Debouncing Strategy

- `EventProcessor._worker_loop` drains queued events into per-root `_PendingRootBatch` structures tracking `first_seen_at`, `last_seen_at`, `event_count`, and bounded `sample_paths`.
- Verification runs once `debounce_seconds` of quiet time elapses (or once `max_batch_wait_seconds` is reached to prevent starvation during sustained writes), or immediately on graceful shutdown when `flush_on_stop=True`.
- Repeated bursts and editor atomic save sequences (`create/modify/delete/move`) coalesce cleanly into a single verified scan run via `BaselineManager`, `DirectoryScanner`, and `ChangeDetectionEngine`.

---

## 6. Scheduled Scan Implementation

- `ScheduledScanRunner` runs periodic full-tree verification across all configured roots using `threading.Event.wait()` for instant wakeup on shutdown.
- Prevents overlapping full scans via non-blocking `_scan_in_progress_lock.acquire(blocking=False)` (`overlapping_scans_skipped`) and serializes baseline/DB operations with `EventProcessor` through a shared `verification_lock` (`threading.RLock`).
- Uses fixed-delay monotonic scheduling after scan completion (recording `missed_or_delayed_intervals` when delayed) and recovers cleanly from transient scan errors without crashing the scheduler loop.

---

## 7. Security Protections

- **Baseline Verification Required Before Startup & Before Every Check:** `MonitoringController.start()` refuses startup (`BaselineVerificationError`) if baseline verification fails; `EventProcessor` and `ScheduledScanRunner` re-verify baseline HMAC-SHA-256 signatures before every comparison.
- **Notifications Treated as Triggers Only:** Raw Watchdog events never directly alter baseline state or assert malicious activity without SHA-256 verification.
- **Preserved Phase 4 Guarantees:** Concurrent mid-write modifications (`changed_during_hash`), permission failures, and missing roots remain `INCONCLUSIVE`, never false `DELETED`.
- **Symlink & Boundary Guards:** Defaults to `follow_symlinks=False`; validates boundaries on both Watchdog events and scanner checks; never prints or logs HMAC secrets.

---

## 8. Platform Compatibility

- Verified on **Windows (`win32`)** with **Python 3.15.2** and **Watchdog `7.1.1`** (`WindowsApiObserver`).
- Designed using cross-platform `watchdog.observers.Observer`, `pathlib`, `os.lstat`, and POSIX/Windows path normalization (`os.path.normcase`, `PurePosixPath`) for Linux `inotify` compatibility.

---

## 9. Actual Test Results

Executed after the final code edit using `D:\SENTINEL FIM\.venv\Scripts\python.exe` (Python `3.15.2`):

- **Dependency Health Check (`python -m pip check`):** `No broken requirements found.` (exit code `0`)
- **Full Pytest Suite (`python -m pytest -ra`):** **100 passed in 14.88s** (exit code `0`, 0 failed, 0 skipped)
  - `tests/test_foundation.py`: 36 passed
  - `tests/test_hasher.py`: 19 passed
  - `tests/test_scanner.py`: 14 passed
  - `tests/test_baseline_integrity.py`: 4 passed
  - `tests/test_baseline.py`: 8 passed
  - `tests/test_detection.py`: 11 passed
  - `tests/test_monitoring.py`: 8 passed

### Live CLI Verification Results
- `main.py --help` & `main.py monitor --help` → exit code `0`
- **Live Watchdog + Debounce CLI Verification** (`main.py monitor --debounce 0.15 --interval 5 --duration 1.5` with live file modify, create, rename, and delete):
  - Observed `Started Watchdog observer (WindowsApiObserver)`
  - Coalesced 6 live OS notifications (`coalesced=6`) into 1 verification run (`verifications=1`): `[MODIFIED] keep.txt`, `[LIKELY_RENAMED] rename_me.txt -> renamed_live.txt`, `[DELETED] del_me.txt`, `[CREATED] created_live.txt`
  - Clean exit `0`, SQLite session finalized: `[('stopped', 6, 6, 0)]`
- **Live Scheduled Scan CLI Verification** (`--interval 0.6 --duration 1.6`):
  - Executed 3 non-overlapping scheduled scans (`runs: 3`, `events: 9`, `sessions: [('stopped', 0, 0, 3)]`), exit code `0`
- **Tampered Baseline Startup Refusal:**
  - `main.py monitor` against modified `baseline.json` → exit code `1`, `Refused monitoring startup: baseline verification failed (invalid_signature)`

---

## 10. Known Limitations

1. **OS Notification Buffer Limits:** Windows `ReadDirectoryChangesW` and Linux `inotify` can drop raw events during extreme bursts or startup races; periodic scheduled scans and queue-overflow rescans mitigate missed events.
2. **Atomic Save Settling:** Rapid editor save sequences rely on `debounce_seconds` to settle before verification; active writes overlapping hashing yield `INCONCLUSIVE`.
3. **Symlink Events Skipped by Default:** When `follow_symlinks=False`, symlink activity in watched folders is ignored.
4. **Local Key Trust Boundary:** HMAC baseline guarantees rely on host protection of the external HMAC key.

---

## 11. Remaining Issues

- **Git repository not initialized:** `.git` absent; no Git operations performed.
- **Deferred Phases 6–8:** Alert classification/dispatch (`alerts/`), JSON/CSV/Markdown report generation (`reporting/`), extended security hardening/tests, and final CI/audit deliverables remain for Phases 6–8.

---

## 12. Phase Completion Status

**Phase 5 is COMPLETE.** All Phase 5 requirements, Watchdog integration, bounded queue & debouncing, scheduled scans, SQLite session persistence, CLI `monitor` command, documentation, and verification checks passed (100/100 tests passing, 0 failed, 0 skipped). Stopping here and awaiting explicit user approval before beginning **Phase 6 (Alerts and Reporting)**.
