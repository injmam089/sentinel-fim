# Sentinel FIM — Security Hardening & Defensive Reliability Guide (Phase 7)

This document describes the defensive threat model, implemented security controls, operational trust boundaries, and known limitations for **Sentinel FIM** as of **Phase 7**.

---

## 1. Threat Model & Trust Assumptions

Sentinel FIM operates as a local integrity monitoring tool executing under a user or service account on Windows or Linux hosts. Its defensive design addresses two threat tiers:

1. **Untrusted / Potentially Manipulated Monitored Data (Primary Target):**
   - Crafted filenames containing NUL bytes, path traversal (`..`), ANSI escape sequences, newlines, HTML/Markdown markup, backticks, or spreadsheet formulas (`=`, `+`, `-`, `@`).
   - Symbolic links, NTFS junctions, special device/FIFO nodes, concurrently modified files (TOCTOU races), inaccessible files, or vanishing targets inside monitored directories.
   - Maliciously altered or truncated baseline JSON, `.sig` files, configuration files, or corrupted SQLite database files.

2. **Host-Local Operational & Configuration Risks:**
   - Weak, empty, single-character, symlinked, or oversized HMAC secret files.
   - Accidental HMAC secret leakage in `__repr__`, logs, SQLite `details`, alerts, or exported JSON/CSV/Markdown reports.
   - Misconfigured or abusive CLI flags / config files attempting unbounded memory allocation (`--chunk-size`, `--max-queue-size`, `--limit`), infinite/NaN timers, or boolean string coercion (`"follow_symlinks": "false"` evaluating truthy in Python).
   - Accidental or malicious overwriting of baselines, detached `.sig` signatures, key files, or SQLite databases via `report export --overwrite`.

3. **Explicit Out-of-Scope / Host Privilege Boundary:**
   - A local attacker who already holds root/Administrator privileges or write access to the **same user context running Sentinel FIM**, its HMAC secret store, and its SQLite database can forge new signatures, stop the watcher, or delete records unless those assets are isolated by host OS controls (separate service account permissions, WORM/remote logging, read-only key storage). Sentinel FIM surfaces local tampering cleanly rather than claiming immunity against privileged host compromise.

---

## 2. Implemented Security Controls

### 2.1 Cryptographic Baseline Integrity & Secret Handling
- **Detached HMAC-SHA-256 Verification Before Parsing (`verify_baseline_signature`, `BaselineManager.verify_and_load`):** Signatures are checked using `hmac.compare_digest` over raw baseline bytes before JSON decoding or schema validation executes.
- **Secret Strength & Size Controls (`validate_secret_bytes`, `MAX_KEY_FILE_BYTES = 4096`):** Requires at least `MIN_SECRET_LENGTH` (`16` bytes) after outer whitespace trimming, rejects key files exceeding `4 KiB`, and enforces at least `MIN_UNIQUE_SECRET_BYTES` (`4` distinct byte values) to reject degenerate keys (e.g. `"aaaaaaaaaaaaaaaa"`).
- **Symlink & File-Type Refusal (`_load_secret_from_file`, `verify_baseline_signature`, `atomic_write_bytes`):** Inspects leaf targets with `os.lstat` / `is_symlink()` and rejects symbolic links, directories, and non-regular files for HMAC keys, baselines, and detached `.sig` files.
- **Payload Size Caps (`MAX_SIGNATURE_FILE_BYTES = 65536`, `MAX_BASELINE_FILE_BYTES = 100 MiB`):** Checked prior to reading/decoding payloads into memory.
- **Traversal-Free History & Protected Updates (`validate_and_parse_baseline`, `BaselineManager.update_baseline`):** Rejects `".."` components and NUL bytes in baseline relative paths, `monitored_roots`, and `previous_baseline_backup`. Updates require `--confirm`, prior verified baseline authenticity, and non-symlink backup directories.
- **Secret Redaction (`SecretResolution.__repr__`, `sanitize_metadata`):** Secrets never enter baselines, audit DBs, logs, or reports; `sanitize_metadata` replaces sensitive key values (`secret`, `hmac_key`, `hmac_secret`, `signature`, `private_key`, `password`, `passphrase`, `token`, `credential`, `api_key`, `authorization`) with `"***REDACTED***"`.

### 2.2 Safe Filesystem Scanning & TOCTOU Protection
- **Chunked Read-Only Hashing (`hash_file`, `validate_chunk_size`):** Opens files strictly read-only (`O_NOFOLLOW` when `follow_symlinks=False`), reads bounded chunks (`DEFAULT_CHUNK_SIZE = 65_536`, maximum `MAX_CHUNK_SIZE = 16 MiB`), and verifies `(st_dev, st_ino)`, file size, and `st_mtime_ns` before, during, and after reading (`HashStatus.CHANGED_DURING_HASH`).
- **Symlink, NTFS Junction & Boundary Enforcement (`DirectoryScanner`):** Skips symlinks and NTFS junction points by default (`follow_symlinks=False`) via `os.lstat` and directory-entry inspection, checks containment inside `allowed_boundaries` when symlinks are explicitly enabled, and deduplicates file paths per scan.

### 2.3 Strict Configuration & Resource Bounds
- **Config Size & Schema Checks (`load_json_config_object`, `load_runtime_settings`, `load_scanner_settings_from_config`):** Rejects symlinked, non-regular, or oversized config files (`> 1 MiB`), forbids NUL bytes, rejects non-string paths, uses strict boolean validation (`require_bool_setting`) so `"false"` never coerces to `True`, validates `alerts.minimum_severity`, validates `logging.*` parameters, and enforces finite numeric bounds (`math.isfinite`) on intervals.
- **Monitoring & CLI Resource Limits (`MonitoringController`, `cli.py`, `ReportFilter`):** Rejects booleans/`NaN`/`Inf` in numeric parameters and caps `--chunk-size` (`16 MiB`), `--max-queue-size` (`100,000`), `--debounce` (`300.0s`), `--interval` / `--duration` (`30 days`), and `--limit` (`10,000`).

### 2.4 SQLite Persistence & Corruption Defenses
- **Deterministic Connection & File-Handle Closing (`_AutoCloseConnection` in `storage/audit.py`):** Closes every SQLite connection upon exiting its `with` context so WAL checkpoints flush cleanly without stale file locks on Windows.
- **Physical & Schema Integrity Checks (`verify_sqlite_integrity`, `ensure_sqlite_integrity`, `DatabaseIntegrityError`):** Refuses symlinked DB files, runs `PRAGMA quick_check(1)` or full `PRAGMA integrity_check`, and checks `storage_schema_version` (`CURRENT_STORAGE_SCHEMA_VERSION = "2"`) before initializing or querying so corrupted DBs or newer unsupported schemas fail cleanly without silent overwrite.
- **Read-Only Query Enforcement & SQLi Resistance (`connect_sqlite(..., read_only=True)`):** Opens read connections with SQLite URI `?mode=ro` and `PRAGMA query_only = ON;` so `report summary`, `report alerts`, and `report export` never alter database files, baselines, or historical evidence. All queries use parameterized `?` bindings and defensive JSON decoding (`safe_json_loads`).

### 2.5 Injection Neutralization & Protected Output Safeguards
- **Log Injection Neutralization (`LogSanitizingFormatter`, `sanitize_log_text`):** Strips ANSI/CSI escape sequences and escapes `\r`, `\n`, `\t`, and control characters in log messages and logger names to prevent multi-line log forging or terminal escape injection; refuses symlink `--log-file` targets and enforces log size/backup caps.
- **CSV Formula Injection Neutralization (`sanitize_csv_cell`):** Prefixes string cells starting with `=`, `+`, `-`, `@`, `\t`, or `\r` (including after leading whitespace) with a leading single quote (`'`) while preserving legitimate quoted/Unicode paths and numeric sizes.
- **Markdown Injection Hardening (`sanitize_markdown_text`, `markdown_code_span`):** Strips ANSI escapes and control/newline breaks, HTML-escapes `<` / `>` / `&` in prose fields, and wraps paths in dynamically sized CommonMark code fences so embedded backticks or newlines cannot escape inline code spans or inject Markdown headings/HTML.
- **Protected-Asset Export Guard (`export_report_file`):** Rejects symlink output destinations and refuses `--overwrite` when the resolved target matches configured/default baselines, `.sig` signatures, HMAC key files, SQLite DB files, or SQLite WAL/SHM/journal sidecars.

---

## 3. Operational Best Practices & Known Limitations

1. **Key Storage:** Prefer external environment injection (`SENTINEL_FIM_HMAC_SECRET`) or a dedicated non-default `--key-file` ACL-restricted to the monitoring service user. Keep key files outside monitored directories.
2. **Windows Permissions:** Python's `os.chmod(..., 0o600)` enforces strict owner-only mode bits on POSIX systems; on Windows NTFS, operators must additionally restrict NTFS ACLs (`icacls`) on `secrets/`, `data/`, and `logs/` folders.
3. **Database Durability:** Avoid running `sentinel-fim` against SQLite files located on unreliable network shares (`SMB`/`NFS`), where SQLite WAL locking semantics may degrade.
4. **Offline Vulnerability Audit Status:** Third-party dependencies remain minimal (`watchdog`, `pytest`, plus stdlib). Automated online advisory scanning (`pip-audit` / `safety`) requires external PyPI/advisory database connectivity and optional tool installation outside this offline sandbox environment.
