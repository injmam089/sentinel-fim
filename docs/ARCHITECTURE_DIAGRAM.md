# Sentinel FIM — Architecture Diagram

This document provides the high-level architecture and trust-boundary data flow of **Sentinel FIM**, reflecting the actual modules implemented across Phases 1–8.

![Sentinel FIM Architecture Diagram](images/architecture.svg)

## Interactive / Mermaid Data-Flow View

```mermaid
flowchart TD
    CLI["CLI Interface<br/>(main.py, cli.py)"] --> Config["Configuration & Validation<br/>(core/config.py, core/scanner.py)"]
    CLI --> BaselineMgr["Signed Baseline Manager<br/>(baseline/manager.py, baseline_integrity.py)"]
    CLI --> Scanner["Directory Scanner<br/>(core/scanner.py)"]
    CLI --> Watcher["Watchdog Monitoring Engine<br/>(watcher.py, processor.py, controller.py)"]
    CLI --> Reporting["JSON / CSV / Markdown Reporting<br/>(reporting/generator.py)"]

    Config --> Scanner
    Config --> Watcher
    Secret["External HMAC Secret<br/>(Env Var or secrets/hmac.key)"] -. "Verified before JSON parse" .-> BaselineMgr

    Scanner --> Hasher["Cryptographic Hashing Engine<br/>(crypto/hasher.py: SHA-256 + fstat TOCTOU)"]
    Hasher --> Scanner

    Watcher -->|"Bounded Queue + Debounce"| Detection
    Scheduler["Scheduled Scanner<br/>(monitoring/scheduler.py)"] -->|"Periodic Non-Overlapping Full Scan"| Scanner

    Scanner -->|"Live ScanResult"| Detection["Change Detection Engine<br/>(detection/engine.py)"]
    BaselineMgr -->|"Authenticated Baseline"| Detection

    BaselineMgr -->|"Audit Trail"| SQLite[("SQLite Storage v2<br/>(storage/events.py, storage/audit.py)")]
    Detection -->|"Runs & Events"| SQLite
    Watcher -->|"Sessions & Activity"| SQLite

    SQLite -->|"Read-Only URI (?mode=ro)"| Alerts["Alert Engine<br/>(alerts/engine.py)"]
    Alerts --> Reporting
```

## Component Trust & Isolation Boundaries

1. **Read-Only Monitored Targets:** `DirectoryScanner`, `hash_file`, and `DirectoryWatcher` open targets strictly read-only (`follow_symlinks=False` default) and never mutate monitored files.
2. **Fail-Closed Baseline Verification:** `BaselineManager.verify_and_load` validates HMAC-SHA-256 via `hmac.compare_digest` over exact baseline bytes before parsing JSON or permitting `scan` / `monitor` / `baseline show` / `baseline update`.
3. **External Key Isolation:** Secret keys reside strictly outside `baseline.json` (environment variable or external key file) and are scrubbed from `__repr__`, logs, audit DBs, alerts, and exported reports.
4. **Watchdog as Trigger Only:** Filesystem notifications never directly emit `MODIFIED`/`DELETED` records or update baselines; every change still runs through HMAC verification, chunked SHA-256 hashing, and `ChangeDetectionEngine`.
5. **Read-Only Reporting & Asset Protection:** `ReportService` queries SQLite via `?mode=ro` + `PRAGMA query_only = ON`, neutralizes CSV/Markdown injection payloads, and blocks `--overwrite` against protected baselines, `.sig` files, keys, and databases.
