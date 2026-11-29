# Sentinel FIM — Project Structure & Architecture

## Overview

Sentinel FIM is a modular Python 3.11+ File Integrity Monitoring (FIM) and Tamper Detection System designed for Windows and Linux. This document describes the completed project architecture through **Phase 8 (Final Security Audit, Documentation & Release Readiness)** and maps every package and artifact to `SENTINEL_FIM_MASTER_REQUIREMENTS.md`.

> **Current Implementation Status:** All 8 sequential project phases are implemented. Automated tests (`122 passed`) and live CLI/Watchdog end-to-end workflows are verified on **Windows 11 (`Python 3.15.2`)**. GitHub Actions CI execution, Linux runtime execution, and online dependency CVE scanning remain documented external checks pending CI/network access.

---

## Directory Tree (Phase 8 Final)

```text
SENTINEL FIM/
├── .github/
│   └── workflows/
│       └── ci.yml                             # GitHub Actions CI workflow (Windows & Ubuntu, Python 3.11–3.13)
├── .gitignore                                 # Excludes venvs, caches, secrets, keys, signatures, DBs, logs, reports
├── main.py                                    # Minimal application entry point delegating to sentinel_fim.cli
├── pytest.ini                                 # Pytest discovery and execution configuration
├── requirements.txt                           # Third-party dependencies (watchdog>=4.0.0, pytest>=8.0.0)
├── README.md                                  # Complete project overview, setup, workflows, screenshots, limitations
├── SENTINEL_FIM_MASTER_REQUIREMENTS.md        # Master Software Requirements Specification (SRS)
├── PHASE_1_IMPLEMENTATION_REPORT.md           # Phase 1 foundation completion report
├── PHASE_1_FINAL_REVIEW_REPORT.md             # Phase 1 environment & spec review report
├── PHASE_2_IMPLEMENTATION_REPORT.md           # Phase 2 hashing & scanner completion report
├── PHASE_3_IMPLEMENTATION_REPORT.md           # Phase 3 baseline management completion report
├── PHASE_4_IMPLEMENTATION_REPORT.md           # Phase 4 change detection completion report
├── PHASE_5_IMPLEMENTATION_REPORT.md           # Phase 5 real-time monitoring completion report
├── PHASE_6_IMPLEMENTATION_REPORT.md           # Phase 6 alerts & reporting completion report
├── PHASE_7_SECURITY_HARDENING_REPORT.md       # Phase 7 security hardening completion report
├── FINAL_PROJECT_AUDIT_REPORT.md              # Phase 8 master compliance matrix, audit & verification report
├── FINAL_RELEASE_READINESS_REPORT.md          # Phase 8 release-readiness verdict and pre-release checklist
├── config/
│   └── config.example.json                    # Sanitized configuration template for all subsystems
├── docs/
│   ├── PROJECT_STRUCTURE.md                   # Architecture and module responsibility documentation
│   ├── ARCHITECTURE_DIAGRAM.md                # Mermaid + embedded SVG architecture and trust-boundary diagram
│   ├── HASHING_AND_SCANNING.md                # Phase 2 hashing, scanning, error handling, and security guide
│   ├── BASELINE_MANAGEMENT.md                 # Phase 3 baseline schema, HMAC protection, and threat model guide
│   ├── CHANGE_DETECTION.md                    # Phase 4 comparison algorithm, classifications & limitations guide
│   ├── REAL_TIME_MONITORING.md                # Phase 5 Watchdog, queue, debouncing & scheduler architecture
│   ├── ALERTS_AND_REPORTING.md                # Phase 6 alert severity rules, deduplication & report schemas
│   ├── SECURITY_HARDENING.md                  # Phase 7 defensive threat model, safeguards & privilege limits
│   ├── FINAL_SECURITY_AUDIT.md                # Phase 8 deep security, SQLite, cross-platform & CVE audit
│   ├── images/
│   │   └── architecture.svg                   # Rendered system architecture & verified data-flow diagram
│   └── samples/
│       ├── sample_report.json                 # Controlled non-sensitive JSON report sample
│       ├── sample_report.csv                  # Controlled non-sensitive CSV alert sample
│       └── sample_report.md                   # Controlled non-sensitive Markdown incident report sample
├── screenshots/
│   ├── 01-project-cli-help.png                # Genuine console capture: CLI help and status
│   ├── 02-baseline-verification.png           # Genuine console capture: key init, baseline create/verify/show
│   ├── 03-change-detection.png                # Genuine console capture: scan diff + tampered baseline refusal
│   ├── 04-realtime-monitoring.png             # Genuine console capture: live Watchdog + scheduled scan lifecycle
│   ├── 05-security-alerts.png                 # Genuine console capture: report summary & alert list
│   └── 06-generated-reports.png               # Genuine console capture: JSON, CSV & Markdown exports/previews
├── sentinel_fim/
│   ├── __init__.py                            # Package metadata (__app_name__, __version__)
│   ├── cli.py                                 # Argparse CLI (`status`, `hash`, `baseline`, `scan`, `monitor`, `report`)
│   ├── logging_config.py                      # Console and RotatingFileHandler logger + log-injection filter
│   ├── core/
│   │   ├── __init__.py                        # Core exports (models, scanner, exclusions, config loader)
│   │   ├── config.py                          # Unified runtime configuration loader & strict validator
│   │   ├── models.py                          # FileMetadata, ScanError, ScanStatistics, ScanResult
│   │   └── scanner.py                         # Safe multi-path DirectoryScanner, exclusions, boundary & junction checks
│   ├── crypto/
│   │   ├── __init__.py                        # Crypto package exports
│   │   └── hasher.py                          # Bounded chunked SHA-256 hashing engine & mid-hash TOCTOU detection
│   ├── baseline/
│   │   ├── __init__.py                        # Baseline management exports
│   │   └── manager.py                         # BaselineManager, schema validation, atomic writes, confirmed updates
│   ├── detection/
│   │   ├── __init__.py                        # Change detection exports
│   │   ├── models.py                          # DetectionEvent, DetectionEventType, DetectionStatistics, DetectionReport
│   │   └── engine.py                          # ChangeDetectionEngine comparison, rename analysis & INCONCLUSIVE guards
│   ├── monitoring/
│   │   ├── __init__.py                        # Real-time monitoring exports
│   │   ├── watcher.py                         # Watchdog observer integration, filters & boundary checks
│   │   ├── processor.py                       # Bounded event queue, debouncing & scoped verification
│   │   ├── scheduler.py                       # Non-overlapping periodic full integrity scan runner
│   │   └── controller.py                      # Central MonitoringController lifecycle & health status
│   ├── alerts/
│   │   ├── __init__.py                        # Alert engine exports
│   │   └── engine.py                          # AlertEngine, AlertSeverity, SecurityAlert, deduplication & redaction
│   ├── reporting/
│   │   ├── __init__.py                        # Reporting exports
│   │   └── generator.py                       # ReportService, injection-hardened JSON/CSV/MD renderers & safe export
│   ├── storage/
│   │   ├── __init__.py                        # Storage exports
│   │   ├── audit.py                           # SQLite connection lifecycle, integrity checks & baseline_audit_log
│   │   └── events.py                          # Thread-safe SQLite v2 store, WAL mode & read-only URI queries
│   └── security/
│       ├── __init__.py                        # Security exports
│       └── baseline_integrity.py              # Detached HMAC-SHA-256 signing/verification & secret validation
└── tests/
    ├── __init__.py                            # Test suite package marker
    ├── test_foundation.py                     # Phase 1 foundation smoke tests (36 tests)
    ├── test_hasher.py                         # Phase 2 SHA-256 hashing unit & edge-case tests (19 tests)
    ├── test_scanner.py                        # Phase 2 directory scanner, boundary & CLI hash tests (14 tests)
    ├── test_baseline_integrity.py             # Phase 3 HMAC-SHA-256 signing & key-management tests (4 tests)
    ├── test_baseline.py                       # Phase 3 baseline lifecycle, atomic write & CLI tests (8 tests)
    ├── test_detection.py                      # Phase 4 change detection, rename, inconclusive & DB tests (11 tests)
    ├── test_monitoring.py                     # Phase 5 Watchdog, debouncing, queue, scheduler & CLI tests (8 tests)
    ├── test_alerts_reporting.py               # Phase 6 alert classification, deduplication & reporting tests (7 tests)
    └── test_security_hardening.py             # Phase 7–8 security hardening & edge-case regression tests (15 tests)
```

---

## Module Responsibilities & Phase Mapping

| Module / Path | Phases | Status | Verified Responsibilities |
| :--- | :---: | :--- | :--- |
| `main.py` | 1 | Implemented | Minimal executable entry point calling `sentinel_fim.cli.main()`. |
| `sentinel_fim/cli.py` | 1–8 | Implemented | `argparse` CLI (`status`, `hash`, `baseline`, `scan`, `monitor`, `report {summary,alerts,export}`) with input bounds and protected-asset export guards. |
| `sentinel_fim/logging_config.py` | 1, 7 | Implemented | Console and `RotatingFileHandler` logging setup with ANSI/newline injection neutralization (`LogSanitizingFormatter`) and symlink checks. |
| `sentinel_fim/core/config.py` | 3–8 | Implemented | Shared configuration parser validating monitoring, baseline, storage, alert, reporting, and logging (`file_path`/`file`) settings cleanly. |
| `sentinel_fim/core/models.py` | 2–3 | Implemented | Structured `FileMetadata`, `ScanError`, `ScanStatistics`, and `ScanResult` models. |
| `sentinel_fim/core/scanner.py` | 2–8 | Implemented | Iterative multi-path `DirectoryScanner`, `ExclusionRules`, size-bounded JSON config loader, deduplication, symlink/junction (`3.11+` reparse-tag fallback) & boundary checks. |
| `sentinel_fim/crypto/hasher.py` | 2, 7 | Implemented | Read-only bounded chunked SHA-256 hashing (`hash_file`, `validate_chunk_size`) and mid-hash TOCTOU detection. |
| `sentinel_fim/baseline/manager.py` | 3, 7 | Implemented | Baseline creation from complete scans, strict JSON schema/path validation, atomic signed writes, and confirmed updates with backup archival. |
| `sentinel_fim/security/baseline_integrity.py` | 3, 7 | Implemented | Detached HMAC-SHA-256 signing/verification (`hmac.compare_digest`), 256-bit key generation, key entropy/size/symlink safeguards, and atomic writes. |
| `sentinel_fim/detection/engine.py` | 4–5 | Implemented | Verified-baseline comparison (full or root-scoped), change classification, conservative rename correlation, and `INCONCLUSIVE` guards. |
| `sentinel_fim/monitoring/` | 5, 7–8 | Implemented | Watchdog observer (shared `is_junction_path`), bounded queue & debouncing, periodic full-scan scheduler, and resource-bounded session controller. |
| `sentinel_fim/alerts/engine.py` | 6–7 | Implemented | Deterministic 5-tier severity rules, `run_id -> session_id` correlation, deduplication, and secret redaction. |
| `sentinel_fim/reporting/generator.py` | 6–8 | Implemented | Read-only report assembly (`ReportService`), injection-hardened JSON/CSV/Markdown rendering, and DB-aware protected-target export refusal. |
| `sentinel_fim/storage/audit.py` | 3–7 | Implemented | Thread-safe SQLite `baseline_audit_log` persistence, `_AutoCloseConnection`, integrity verification, and parameterized read-only queries. |
| `sentinel_fim/storage/events.py` | 4–7 | Implemented | Thread-safe SQLite `v2` store (`detection_*`, `monitoring_*`, `alerts`, `schema_metadata`), WAL mode, and read-only URI queries. |
| `tests/` | 1–8 | Implemented | 122 automated `pytest` tests across 9 test files covering all 8 phases. |
