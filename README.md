# Sentinel FIM — File Integrity Monitoring & Tamper Detection System

![Python](https://img.shields.io/badge/Python-3.11%2B%20(Verified%203.15.2)-blue)
![Platform](https://img.shields.io/badge/Platform-Windows%20(Verified)%20%7C%20Linux%20(CI%20Ready)-lightgrey)
![Hash](https://img.shields.io/badge/Digest-SHA--256-informational)
![Baseline](https://img.shields.io/badge/Baseline%20Auth-HMAC--SHA--256-orange)
![Storage](https://img.shields.io/badge/Storage-SQLite%20(WAL%20%2B%20Read--Only%20URI)-purple)
![Tests](https://img.shields.io/badge/Tests-122%20Passed%20(pytest)-brightgreen)

**Sentinel FIM** is a defensive, modular Python 3.11+ File Integrity Monitoring (FIM) and tamper-detection tool that creates HMAC-SHA-256 authenticated file fingerprint baselines, detects unexpected filesystem changes with conservative rename attribution and false-deletion safeguards, observes directories continuously via Python Watchdog alongside scheduled full scans, persists structured evidence in SQLite, and produces injection-hardened JSON, CSV, and Markdown reports.

---

## 1. Project Overview & Motivation

Configuration files, application binaries, scripts, and sensitive operational directories on hosts can change silently through misconfiguration, human error, failed deployments, or unauthorized tampering. Checking integrity reliably requires more than naive timestamp comparisons or unauthenticated file lists:

- An unsigned JSON baseline on disk can be modified alongside target files without detection.
- Naive filesystem scanners can hang on cyclic symlinks, lock or mutate monitored files, produce torn hashes during concurrent writes, or emit false deletion alerts when directories become temporarily unreadable.
- Real-time OS event watchers (`ReadDirectoryChangesW` / `inotify`) can drop notifications under burst load if paired with blocking hashing loops and no periodic reconciliation.
- Crafted filenames containing newlines, ANSI escapes, backticks, HTML, or spreadsheet formulas (`=cmd|...`) can spoof logs, corrupt Markdown reports, or execute spreadsheet formulas when alerts are triaged.

Sentinel FIM addresses these failure modes with a fail-closed, read-only monitoring architecture separated into explicit modules across CLI, configuration, hashing, scanning, baseline integrity, detection, real-time monitoring, SQLite persistence, alerting, and reporting.

---

## 2. Core Features

- **Read-Only Chunked SHA-256 Hashing:** Streams files in bounded chunks (`64 KiB` default, capped at `16 MiB`) with pre/open/post `os.lstat` + `os.fstat` verification to detect mid-hash modifications (`CHANGED_DURING_HASH`) without modifying targets.
- **Safe Multi-Path Traversal:** Supports files, single directories, multiple overlapping roots (canonical deduplication), recursive/non-recursive modes, directory/extension/glob `ExclusionRules`, symlink/NTFS junction skipping (`follow_symlinks=False` default), and `allowed_boundaries` enforcement.
- **HMAC-SHA-256 Authenticated Baselines:** Stores detached `.sig` signatures checked via `hmac.compare_digest` **before** parsing JSON; keeps secret keys completely external (environment variable or 256-bit `secrets.token_hex(32)` key file); requires `--confirm` and archives versioned prior backups on updates.
- **Conservative Change Detection:** Classifies `UNCHANGED`, `MODIFIED`, `DELETED`, `CREATED`, `LIKELY_RENAMED` (unique non-empty SHA-256 match), `RENAME_CANDIDATE` (explicit ambiguity preservation), and `INCONCLUSIVE` (preventing unreadable files/roots from triggering false `DELETED` alerts).
- **Watchdog Real-Time + Periodic Scheduled Monitoring:** Non-blocking bounded event queue (`queue.Queue`), per-root debouncing, queue-overflow full reconciliation rescans, non-overlapping scheduled full scans, internal artifact self-exclusion, and graceful shutdown drain.
- **Auditable Alerts & Hardened Reports:** Deterministic 5-tier severity rules (`INFO` to `CRITICAL`), `run_id -> session_id` correlation, deduplication, secret redaction, SQLite physical/schema integrity checks, read-only `?mode=ro` reporting queries, CSV formula neutralization, Markdown/log injection escaping, and protected-asset export refusal.

---

## 3. Architecture Overview

![Sentinel FIM Architecture Diagram](docs/images/architecture.svg)

See [Architecture Diagram & Data-Flow Guide](docs/ARCHITECTURE_DIAGRAM.md) for the interactive Mermaid view and trust-boundary summary.

### Visual Walkthrough (Genuine CLI Screenshots)

<details open>
<summary><strong>1. CLI Help & Configuration Status</strong></summary>

![Sentinel FIM CLI Help and Status](screenshots/01-project-cli-help.png)

</details>

<details>
<summary><strong>2. HMAC Key Generation, Baseline Creation, Verification & Inspection</strong></summary>

![Sentinel FIM Baseline Verification](screenshots/02-baseline-verification.png)

</details>

<details>
<summary><strong>3. Controlled Change Detection & Fail-Closed Tampered Baseline Refusal</strong></summary>

![Sentinel FIM Change Detection and Tamper Refusal](screenshots/03-change-detection.png)

</details>

<details>
<summary><strong>4. Live Watchdog Real-Time Monitoring & Periodic Scheduled Scans</strong></summary>

![Sentinel FIM Real-Time Watchdog Monitoring](screenshots/04-realtime-monitoring.png)

</details>

<details>
<summary><strong>5. Correlated Security Alerts & Report Summary</strong></summary>

![Sentinel FIM Security Alerts and Summary](screenshots/05-security-alerts.png)

</details>

<details>
<summary><strong>6. Atomic JSON, CSV & Markdown Report Exports and Previews</strong></summary>

![Sentinel FIM Generated Reports](screenshots/06-generated-reports.png)

</details>

---

## 4. Technology Stack

| Component | Technology | Purpose |
| :--- | :--- | :--- |
| **Runtime** | Python `3.11+` (verified locally on `3.15.2`) | Core application runtime (`from __future__ import annotations`, `StrEnum`, `dataclasses`) |
| **Cryptographic Integrity** | `hashlib`, `hmac`, `secrets` (stdlib) | SHA-256 digests, detached HMAC-SHA-256 signatures, 256-bit key generation |
| **Filesystem Watching** | `watchdog>=4.0.0` (verified `7.1.1`) | OS-native `WindowsApiObserver` (`ReadDirectoryChangesW`) and `InotifyObserver` |
| **Persistence** | `sqlite3` (stdlib) | Schema v2 WAL store (`detection_runs`, `detection_events`, `monitoring_*`, `alerts`, `baseline_audit_log`) |
| **Reporting & CLI** | `argparse`, `json`, `csv`, `logging` (stdlib) | CLI interface, RFC-4180 CSV, JSON, Markdown, and sanitized rotating logs |
| **Automated Testing** | `pytest>=8.0.0` (verified `9.2.0`) | Unit, integration, Watchdog, SQLite concurrency, and security regression suite |
| **CI Automation** | GitHub Actions (`.github/workflows/ci.yml`) | Multi-OS/Python test matrix definition (`windows-latest`, `ubuntu-latest`) |

---

## 5. Installation & Setup

### Prerequisites
- Python **3.11+**
- Windows or Linux filesystem

### Setup (Windows PowerShell)

```powershell
# 1. Create virtual environment
python -m venv .venv

# 2. Install minimal dependencies
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# 3. Verify package integrity and baseline tests
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m pytest -ra
```

### Setup (Linux / macOS)

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pip check
.venv/bin/python -m pytest -ra
```

*(Note: On Windows systems where the `WindowsApps` app execution alias intercepts `python`, invoke `.venv\Scripts\python.exe` explicitly.)*

---

## 6. Configuration

Copy [config/config.example.json](config/config.example.json) to a local untracked `config/config.json` (excluded from Git via `.gitignore`) and customize paths and exclusions:

```json
{
  "monitoring": {
    "paths": ["./watched"],
    "recursive": true,
    "follow_symlinks": false,
    "periodic_scan_interval_seconds": 300,
    "exclusions": {
      "directories": [".git", "__pycache__", ".venv", "data", "logs", "reports", "secrets"],
      "extensions": [".tmp", ".swp", ".log"],
      "patterns": ["~$*", "*.bak"]
    }
  },
  "baseline": {
    "file_path": "data/baseline.json",
    "hmac_secret_env_var": "SENTINEL_FIM_HMAC_SECRET",
    "hmac_secret_file": "secrets/hmac.key",
    "verify_on_startup": true
  },
  "storage": {
    "database_path": "data/sentinel_fim.db"
  },
  "alerts": {
    "minimum_severity": "LOW"
  },
  "reporting": {
    "output_directory": "reports"
  }
}
```

Security validation enforces a `1 MiB` config ceiling, non-symlink regular files, strict booleans (`"false"` will fail rather than coerce to `True`), finite intervals, NUL-byte checks, valid severity levels, and strict logging bounds.

---

## 7. Operational Workflows & CLI Examples

### A. Status & Ad-Hoc SHA-256 Hashing

```powershell
# Show status and check configuration validity
.\.venv\Scripts\python.exe main.py status --config config\config.example.json

# Read-only SHA-256 scan with exclusions and JSON output
.\.venv\Scripts\python.exe main.py hash .\watched --exclude-ext .tmp --json
```

### B. Baseline Creation, Verification & Confirmed Updates

Provide the HMAC secret via environment variable **or** generate an external 256-bit key file:

```powershell
# Option 1: Generate an external 256-bit HMAC key file and create initial baseline
.\.venv\Scripts\python.exe main.py baseline create --path .\watched --init-key

# Option 2: Supply HMAC secret via environment variable
$env:SENTINEL_FIM_HMAC_SECRET = "<your-high-entropy-secret-min-16-bytes>"
.\.venv\Scripts\python.exe main.py baseline create --path .\watched

# Verify detached HMAC-SHA-256 signature and schema
.\.venv\Scripts\python.exe main.py baseline verify

# Inspect verified entries and version history (refuses tampered baselines)
.\.venv\Scripts\python.exe main.py baseline show

# Explicitly update baseline after verifying authorized changes (archives previous baseline & .sig)
.\.venv\Scripts\python.exe main.py baseline update --path .\watched --confirm
```

### C. File Change Detection (`scan`)

```powershell
# Verify baseline, scan targets, detect changes, and store results in SQLite
.\.venv\Scripts\python.exe main.py scan --path .\watched

# Run using config file and emit structured JSON
.\.venv\Scripts\python.exe main.py scan --config config\config.json --json
```

Scan exit codes: `0` (verified clean), `2` (verified baseline with findings/inconclusive items), `1` (baseline verification failed or configuration/database error).

### D. Real-Time Monitoring (`monitor`)

```powershell
# Continuous Watchdog observation + 300s periodic full scans (Ctrl+C to drain & stop cleanly)
.\.venv\Scripts\python.exe main.py monitor --config config\config.json --initial-scan

# Custom debounce and bounded test duration
.\.venv\Scripts\python.exe main.py monitor --path .\watched --debounce 1.0 --interval 60 --duration 30
```

### E. Alerts & Report Generation (`report`)

```powershell
# Summarize runs, sessions, and alert severities
.\.venv\Scripts\python.exe main.py report summary --db data\sentinel_fim.db

# Filter alerts by severity, event type, or UTC ISO-8601 time range
.\.venv\Scripts\python.exe main.py report alerts --severity MEDIUM --since 2026-11-29T00:00:00Z

# Atomically export JSON, CSV, or Markdown reports
.\.venv\Scripts\python.exe main.py report export --format json -o reports\audit.json
.\.venv\Scripts\python.exe main.py report export --format csv -o reports\alerts.csv
.\.venv\Scripts\python.exe main.py report export --format markdown -o reports\incident.md
```

Controlled sample outputs generated from real CLI runs are available in:
- [docs/samples/sample_report.json](docs/samples/sample_report.json)
- [docs/samples/sample_report.csv](docs/samples/sample_report.csv)
- [docs/samples/sample_report.md](docs/samples/sample_report.md)

---

## 8. Security Controls & Threat Model Summary

Sentinel FIM protects integrity verification workflows against unprivileged tampering, untrusted filenames, symlink escapes, configuration abuse, and report injection:

- **Fail-Closed Authenticity:** `verify_baseline_signature` verifies the detached HMAC-SHA-256 tag over raw baseline bytes with `hmac.compare_digest` before JSON parsing; missing keys raise `KeyUnavailableError` and never auto-regenerate secrets.
- **External Key Isolation & Redaction:** Keys are restricted (`>= 16` bytes, `>= 4` unique bytes, `<= 4096` bytes, symlinks refused) and scrubbed from `SecretResolution.__repr__`, logs, SQLite `details`, alerts, and reports.
- **Path, Symlink & Junction Guards:** Skips symlinks and NTFS junctions by default (`follow_symlinks=False`, Python `3.11+` reparse-tag fallback), validates `relative_path` traversal rules, enforces `allowed_boundaries`, and validates TOCTOU invariants (`O_NOFOLLOW` where supported + `fstat` inode/size/mtime checks).
- **SQLite & Export Protections:** Parameterized SQL queries, `_AutoCloseConnection` handle hygiene, `PRAGMA quick_check(1)` / `integrity_check`, future schema downgrade refusal, `?mode=ro` read-only queries, CSV formula neutralization, Markdown/log injection escaping, and refusal to overwrite baselines, `.sig`, `.key`, `.secret`, or `.db` assets.

See [docs/SECURITY_HARDENING.md](docs/SECURITY_HARDENING.md) and [docs/FINAL_SECURITY_AUDIT.md](docs/FINAL_SECURITY_AUDIT.md) for the complete security review.

---

## 9. Testing & Verification Results

Executed cleanly after final Phase 8 edits using `D:\SENTINEL FIM\.venv\Scripts\python.exe` (`Python 3.15.2`, Windows 11):

- **`pip check`:** `No broken requirements found.` (exit `0`)
- **`pytest -ra`:** **`122 passed in 17.72s`** (`0` failed, `0` skipped) across 9 test files:
  - `test_foundation.py` (`36`), `test_hasher.py` (`19`), `test_scanner.py` (`14`), `test_security_hardening.py` (`15`), `test_detection.py` (`11`), `test_baseline.py` (`8`), `test_monitoring.py` (`8`), `test_alerts_reporting.py` (`7`), `test_baseline_integrity.py` (`4`).
- **Python 3.11 AST Check:** `0` syntax errors across all source and test files (`ast.parse(..., feature_version=(3, 11))`).
- **End-to-End Windows CLI & Watchdog Verification:** Verified all 15 CLI `--help`/`--version` outputs, baseline create/verify/show, controlled modify/delete/create/rename scan detection, live `WindowsApiObserver` + scheduled scan monitoring, alert generation, JSON/CSV/Markdown exports, secret redaction, SQLite integrity check, protected export path refusal, and tampered baseline refusal.

---

## 10. Project Structure & Further Documentation

Full tree and module mappings live in [docs/PROJECT_STRUCTURE.md](docs/PROJECT_STRUCTURE.md):

- [SENTINEL_FIM_MASTER_REQUIREMENTS.md](SENTINEL_FIM_MASTER_REQUIREMENTS.md) — Authoritative SRS
- [docs/HASHING_AND_SCANNING.md](docs/HASHING_AND_SCANNING.md) — Hashing engine & scanner behavior
- [docs/BASELINE_MANAGEMENT.md](docs/BASELINE_MANAGEMENT.md) — Baseline schema & HMAC design
- [docs/CHANGE_DETECTION.md](docs/CHANGE_DETECTION.md) — Comparison passes & rename heuristics
- [docs/REAL_TIME_MONITORING.md](docs/REAL_TIME_MONITORING.md) — Watchdog queue, debouncing & scheduler
- [docs/ALERTS_AND_REPORTING.md](docs/ALERTS_AND_REPORTING.md) — Severity rules & report formats
- [docs/SECURITY_HARDENING.md](docs/SECURITY_HARDENING.md) — Threat model & defensive safeguards
- [docs/FINAL_SECURITY_AUDIT.md](docs/FINAL_SECURITY_AUDIT.md) — Phase 8 final security audit
- [FINAL_PROJECT_AUDIT_REPORT.md](FINAL_PROJECT_AUDIT_REPORT.md) — Consolidated SRS compliance matrix & results
- [FINAL_RELEASE_READINESS_REPORT.md](FINAL_RELEASE_READINESS_REPORT.md) — Release verdict & pre-release checklist

---

## 11. Known Limitations

1. **Not Antivirus, EDR, or IPS:** Sentinel FIM detects observed filesystem fingerprint drift and metadata anomalies; it does not inspect file payloads for malware signatures, block malicious writes at kernel level, or automatically revert files.
2. **Same-Host Privilege Boundary:** If a local attacker obtains root/Administrator access (or write access to the monitoring user context, external HMAC key, and SQLite DB), they can forge signatures, stop monitoring, or edit local DB records unless isolated by OS permissions (`icacls` / POSIX `0600`) and remote SIEM log shipping.
3. **Cross-Platform Runtime Coverage:** Runtime verification was executed on **Windows 11 (`Python 3.15.2`)**. Linux runtime execution (`InotifyObserver`, POSIX `O_NOFOLLOW`, `0o600` ACL isolation) is designed and code-inspected but **not yet runtime-verified** locally.
4. **Offline Dependency CVE Audit:** Online advisory scanning (`pip-audit`) is **`NOT TESTED`** in this offline sandbox (`pip check` only confirmed package consistency). Run `pip-audit` before production deployment.
5. **Windows Lack of `O_NOFOLLOW`:** Unlike POSIX, Windows relies on pre-open `os.lstat` / reparse-tag checks plus `os.fstat` verification; a privileged microsecond race remains theoretically possible.
6. **Snapshot / Transient Timing Bounds:** Changes made and reverted entirely between manual `scan` runs—or before `monitor` starts / during OS notification buffer drops—are only bounded by periodic scan frequency.

---

## 12. Future Improvements

- Execute `.github/workflows/ci.yml` on GitHub-hosted Windows and Ubuntu runners across Python `3.11–3.13` and run `pip-audit` in CI.
- Add optional signed/append-only external syslog or webhook alert forwarding for off-host tamper resistance.
- Add explicit Windows NTFS ACL (`icacls`) helper guidance/verification checks alongside `0o600` key creation.

---

## 13. Author & Repository Information

- **Project:** Sentinel FIM — File Integrity Monitoring & Tamper Detection System (`v0.1.0`)
- **Workspace Path:** `D:\SENTINEL FIM`
- **Repository Status:** Local workspace project (`.git` not yet initialized; see [FINAL_RELEASE_READINESS_REPORT.md](FINAL_RELEASE_READINESS_REPORT.md) before publishing)..
