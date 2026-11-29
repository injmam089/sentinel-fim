# Sentinel FIM — Real-Time Monitoring Engine (Phase 5)

## 1. Monitoring Architecture

Phase 5 adds continuous filesystem observation and scheduled full integrity verification without compromising Phase 3 baseline trust or Phase 4 change-detection guarantees:

```text
Watchdog Observer (WindowsApiObserver / InotifyObserver / FSEventsObserver)
   │  (filters exclusions, internal DB/baseline paths, symlinks, boundaries)
   ▼
Bounded Queue (EventProcessor, max_queue_size)  ──[overflow]──▶ Full-Rescan Flag + DB Record
   │
   ▼  (debounce quiet window per monitored root)
Shared Verification Lock (threading.RLock) ◀── ScheduledScanRunner (periodic full scans)
   │
   ├─▶ BaselineManager.verify_and_load()  (HMAC-SHA-256 verified every run)
   ├─▶ DirectoryScanner.scan()            (read-only SHA-256 verification)
   ├─▶ ChangeDetectionEngine.detect()     (scoped to affected root, or full)
   └─▶ DetectionEventStore                (persists runs, events, monitoring activity)
```

### Core Components
- **`sentinel_fim/monitoring/watcher.py` (`DirectoryWatcher`)** — Schedules Watchdog observers across multiple files/directories, applies `ExclusionRules`, skips symlinks/junctions by default, isolates handler errors, and handles startup/shutdown cleanly.
- **`sentinel_fim/monitoring/processor.py` (`EventProcessor`)** — Decouples Watchdog observer callbacks from hashing/DB I/O using a bounded `queue.Queue`, coalesces burst modifications per affected root, triggers full verification on queue overload, and executes verified comparisons.
- **`sentinel_fim/monitoring/scheduler.py` (`ScheduledScanRunner`)** — Runs periodic full integrity scans across all monitored roots to catch missed OS notifications, prevents overlapping full scans, tracks delayed/missed intervals, and recovers from transient scan errors.
- **`sentinel_fim/monitoring/controller.py` (`MonitoringController`)** — Verifies baseline authenticity before starting workers, validates monitored roots, records `monitoring_sessions` startup/shutdown in SQLite, monitors component health, and drains gracefully on `Ctrl+C` or `stop()`.

---

## 2. Watchdog Integration & Observer Lifecycle

- Uses `watchdog.observers.Observer` so Watchdog selects the native backend (`WindowsApiObserver` via `ReadDirectoryChangesW` on Windows, `InotifyObserver` on Linux, `FSEventsObserver` on macOS).
- Single-file targets schedule the parent directory non-recursively and filter events strictly to the configured filename.
- Exclusions are evaluated early inside the Watchdog handler, **except** atomic temp-file replacement moves (`excluded.tmp -> tracked.txt`), which are preserved so real target edits are still verified.
- Internal Sentinel FIM files (`baseline.json`, `.sig`, `sentinel_fim.db` + `-wal`/`-shm`/`-journal`, key file, and log file) are automatically excluded from triggering self-monitoring loops.

---

## 3. Event Queue & Debouncing Strategy

- **Non-Blocking Enqueue:** Watchdog threads use `queue.put_nowait()`. Observer callbacks never block on hashing or SQLite writes.
- **Bounded Capacity (`max_queue_size`):** Prevents unbounded memory growth under event storms. When the queue is full, dropped events are counted (`events_dropped`), persisted as `queue_dropped` in `monitoring_activity`, and set `_overflow_rescan_needed` so all monitored roots are reconciled as soon as the worker catches up.
- **Burst Debouncing:** Incoming events are grouped by affected root. Verification runs once `debounce_seconds` elapses without new events for that root (or after `max_batch_wait_seconds` to prevent starvation under continuous writes).
- **Graceful Shutdown Drain:** `stop()` stops Watchdog first, wakes the scheduler immediately, and allows `EventProcessor` (`flush_on_stop=True`) to drain ready batches before closing the monitoring session in SQLite.

---

## 4. Scheduled Integrity Verification & Thread Safety

- **Why Periodic Scans Are Required:** OS filesystem notification APIs (`ReadDirectoryChangesW` / `inotify`) can drop events under extreme load, buffer exhaustion, or directory tree churn. `ScheduledScanRunner` executes periodic full-tree verification across all configured roots.
- **Mutual Exclusion (`verification_lock` & `_scan_in_progress_lock`):**
  - `_scan_in_progress_lock` guarantees two full scheduled scans never overlap.
  - Shared `verification_lock` (`threading.RLock`) ensures event-triggered root checks and scheduled full scans serialize baseline verification and SQLite persistence cleanly.
  - `DetectionEventStore` and `BaselineAuditStore` protect SQLite connections with internal `RLock`s and cleanly close connections per call.

---

## 5. Verification Policy & Security Guarantees

1. **Notifications Are Triggers Only:** Watchdog events never directly create `MODIFIED`/`DELETED` records or modify baselines. Every verification still loads and HMAC-verifies the baseline and computes SHA-256 via `DirectoryScanner` + `ChangeDetectionEngine`.
2. **Fail-Closed Startup:** If baseline verification fails (`missing_baseline`, `invalid_signature`, `key_unavailable`, or schema error), `MonitoringController.start()` refuses to start monitoring.
3. **False-Deletion Protections Preserved:** Transient mid-write changes (`changed_during_hash`), permission failures, and missing roots remain `INCONCLUSIVE`, never false `DELETED`.
4. **No Automatic Baseline Updates & No Remediation:** Monitored files and baselines remain strictly unmutated by monitoring.

---

## 6. Platform & Security Limitations

1. **Windows `ReadDirectoryChangesW` Buffer Limits:** Under extreme simultaneous burst activity across huge trees, Windows may emit overflow errors or drop raw notifications; `ScheduledScanRunner` and queue-overflow rescanning mitigate missed notifications.
2. **Linux `inotify` Watch Limits:** Large directory trees on Linux can hit `fs.inotify.max_user_watches` (`ENOSPC`), which surfaces as `WatcherStartupError` / `observer_error` logged to SQLite.
3. **Symlink Visibility:** With `follow_symlinks=False` (default), symlink creation/modification inside watched directories is ignored safely.
4. **Watchdog Rename Ordering on Atomic Saves:** Editors saving via temp-file swap or delete+create rely on the debounce window to coalesce before verification runs.
5. **Same-Host Trust Boundary:** Local HMAC key secrecy and host privileges still govern overall trust (see `docs/BASELINE_MANAGEMENT.md`).

---

## 7. CLI Usage Examples

```powershell
# Monitor using config/config.example.json
.venv\Scripts\python.exe main.py monitor --config config/config.example.json

# Monitor specific path(s) with explicit periodic interval (300s) and debounce (2s)
.venv\Scripts\python.exe main.py monitor --path ./watched --interval 300 --debounce 2

# Run bounded monitoring for 10 seconds with initial scan and JSON output
.venv\Scripts\python.exe main.py monitor --config config/config.example.json --initial-scan --duration 10 --json
```
