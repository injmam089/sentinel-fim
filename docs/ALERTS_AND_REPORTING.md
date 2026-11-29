# Sentinel FIM — Alerts and Reporting Engine (Phase 6)

## 1. Architecture Overview

Phase 6 transforms persisted SQLite verification records (`detection_events`, `detection_runs`, `monitoring_sessions`, `monitoring_activity`, and `baseline_audit_log`) into structured, auditable alerts and multi-format reports without altering baselines or historical evidence.

- **`sentinel_fim/alerts/engine.py` (`AlertEngine`)** — Maps detection, monitoring, and baseline-audit records into `SecurityAlert` instances with deterministic `alert_id`s, `run_id -> session_id` correlation, deduplication, and secret redaction (`sanitize_metadata`).
- **`sentinel_fim/reporting/generator.py` (`ReportService`)** — Queries SQLite read-only under validated `ReportFilter` constraints (`since`, `until`, `min_severity`, `event_types`, `limit`) and exports JSON, CSV, and Markdown reports atomically with overwrite protection.

---

## 2. Deterministic Severity Rules

Alerts reflect **operational verification priority**, never confirmed intrusion or malware assertions:

| Severity | Assigned To | Rationale |
| :--- | :--- | :--- |
| **CRITICAL** | `STARTUP_REFUSED`, `BASELINE_VERIFICATION_FAILED`, `KEY_UNAVAILABLE` | The trusted baseline anchor or its HMAC secret failed validation; integrity cannot be asserted until resolved. |
| **HIGH** | `QUEUE_OVERLOAD`, `OBSERVER_ERROR`, `BOUNDARY_VIOLATION`, `VERIFICATION_ERROR`, `SCHEDULED_SCAN_ERROR`, `BASELINE_REJECTED`, `INCONCLUSIVE` (`outside_boundary` / `missing_root` / `root_not_scanned`) | Monitoring coverage or security boundaries were degraded, creating blind-spot risk. |
| **MEDIUM** | `MODIFIED`, `DELETED`, `INCONCLUSIVE` (file-level permission/lock/mid-hash change), `BROKEN_SYMLINK` | Existing baselined files changed or could not be hashed; verify authorization or resolve access constraints. |
| **LOW** | `CREATED`, `LIKELY_RENAMED`, `RENAME_CANDIDATE` | New or heuristically moved files observed; confirm expected provenance before updating baseline. |
| **INFO** | `UNCHANGED` (when explicitly requested via `--include-unchanged`) | Verified match with trusted baseline. |

---

## 3. Alert Deduplication & Correlation

- **Session Correlation:** `AlertEngine` builds a `run_id -> session_id` lookup from persisted `monitoring_activity` records (`event_processed` and `scheduled_scan`) so every alert triggered during real-time monitoring links back to its `session_id`.
- **Deduplication (`deduplicate=True` default):**
  - Repeated detection findings sharing the same `(event_type, primary_path, previous_path, previous_hash, current_hash)` coalesce into a single alert tracking `occurrence_count`, `first_seen`, `last_seen`, and `correlated_event_ids`.
  - Different hash transitions (e.g., `hash_A -> hash_B` followed by `hash_B -> hash_C`) produce separate alerts.
  - Passing `--no-deduplicate` preserves 1-to-1 per-record expansion.
- **Stable Alert Identifiers:** `alert_id` (`alt-<16-hex>`) is derived deterministically via SHA-256 over the deduplication identity key (or raw record identity when `deduplicate=False`).

---

## 4. Report Formats & Schemas

### JSON (`report_schema_version = "1.0"`)
Contains `report_schema_version`, `generated_at`, `generator`, `filters`, `monitoring_period`, `summary`, `alerts`, `events`, `detection_runs`, `monitoring_sessions`, `baseline_audit_events`, `warnings`, and explicit `limitations`.

### CSV (UTF-8, RFC-4180 escaping)
Stable 18-column header:
`alert_id,event_id,run_id,session_id,event_type,severity,primary_path,affected_paths,detection_timestamp,first_seen,last_seen,occurrence_count,previous_hash,current_hash,previous_size,current_size,explanation,recommended_actions`

### Markdown
Includes:
1. Executive Summary (Observed Facts)
2. Monitoring Period & Scope
3. Severity Breakdown
4. Event-Type Breakdown
5. Observed Integrity & Monitoring Alerts
6. Inconclusive Events & Operational Limitations
7. Recommended Defensive Investigation Actions (Advisory)

Observed facts and advisory recommendations are strictly separated.

---

## 5. Reliability, Storage & Security Controls

- **Read-Only Reporting:** `ReportService` never modifies `baseline.json`, `.sig`, monitored files, or historical `detection_events`.
- **Atomic File Writes & Overwrite Protection:** `export_report_file` uses sibling temporary files (`atomic_write_bytes`) and refuses to overwrite existing files unless `--overwrite` is explicitly provided.
- **Secret Redaction:** `sanitize_metadata` redacts keys containing secret/signature/token/password substrings.
- **SQLite Schema Versioning:** `schema_metadata` tracks `storage_schema_version = "2"` (supporting idempotent `alerts` storage and timestamp indices alongside Phase 4/5 tables).
- **Malformed/Missing Data Resilience:** Malformed `details_json`, missing paths, or invalid timestamps produce explicit `warnings` instead of crashing export.

---

## 6. CLI Usage Examples

```powershell
# Show overall monitoring, run, and alert severity summary
.venv\Scripts\python.exe main.py report summary --db data/sentinel_fim.db

# List alerts filtered by minimum severity and time window
.venv\Scripts\python.exe main.py report alerts --severity MEDIUM --since 2026-11-29T00:00:00Z

# Export JSON, CSV, and Markdown reports safely (auto-named or explicit --output)
.venv\Scripts\python.exe main.py report export --format json --output reports/audit.json
.venv\Scripts\python.exe main.py report export --format csv --output reports/alerts.csv
.venv\Scripts\python.exe main.py report export --format markdown --output reports/incident.md --config config/config.example.json
```
