# Sentinel FIM — Final Security Audit (Phase 8)

**Audit Date:** 2026-11-29
**Audited Scope:** Complete `sentinel_fim/` codebase, `config/config.example.json`, `tests/`, `.gitignore`, `requirements.txt`, and documentation
**Runtime Tested:** Windows 11 (`win32`, Build 26300), Python `3.15.2` (`.venv`), `watchdog 7.1.1`, `pytest 9.2.0`

---

## 1. Executive Audit Summary

A complete static and dynamic security review of Sentinel FIM verified fail-closed cryptographic baseline handling, read-only target scanning, bounded configuration/CLI inputs, injection-hardened logging and reporting, and physical SQLite integrity verification. During the Phase 8 audit itself, direct testing exposed three subtle defects—two cross-version/config edge cases and one protected-target omission in CLI `report export --db` without `--config`—all three of which were fixed and regression-tested cleanly in Phase 8.

**Two explicit external verification gaps remain `NOT TESTED` / `NOT VERIFIED` in this offline Windows environment:**
1. **Dependency Vulnerability Audit (`pip-audit` / CVE feed):** **`NOT TESTED`** (offline sandbox; `pip-audit` is not installed).
2. **Linux Runtime Execution:** **`NOT VERIFIED`** at runtime (no WSL/Linux environment available; verified via cross-platform static inspection and Python 3.11 AST verification only).

---

## 2. Detailed Security Domain Reviews

### A. Cryptographic Security (`sentinel_fim/security/baseline_integrity.py`, `sentinel_fim/baseline/manager.py`, `sentinel_fim/crypto/hasher.py`)

| Control Under Review | Verified Implementation | Assessment & Limitations |
| :--- | :--- | :--- |
| **CSPRNG Key Generation** | `generate_hmac_secret_file(..., num_bytes=32)` calls `secrets.token_hex(32)` (`256` random bits encoded as 64 lowercase hex characters), written atomically with `os.chmod(..., 0o600)`. | **PASS** — Uses Python `secrets` (OS CSPRNG). Note: on Windows NTFS, POSIX `0o600` does not restrict multi-user ACLs; operators must apply `icacls`. |
| **Key Entropy & Size Validation** | `validate_secret_bytes` rejects secrets exceeding `4096` bytes, trimmed length `< 16` bytes, or fewer than `4` distinct byte values (`MIN_UNIQUE_SECRET_BYTES = 4`). Leaf symlinks and directories are rejected via `os.lstat`. | **PASS (with documented limit)** — Prevents trivial repeated-character keys (`"aaaaaaaaaaaaaaaa"`), while externally supplied high-entropy keys remain the operator's responsibility (short 16-byte ASCII passwords pass diversity checks if `>= 4` distinct chars). |
| **Constant-Time Verification** | `verify_hmac_bytes` computes `hmac.new(secret.strip(), payload, hashlib.sha256).digest()` and compares digests using `hmac.compare_digest(actual_digest, expected_digest)`. | **PASS** — Resistant to signature comparison timing side channels. |
| **No Silent Key Regeneration** | Missing keys raise `KeyUnavailableError` (`KEY_UNAVAILABLE`) across `resolve_hmac_secret`, `create_baseline`, `verify_and_load`, `scan`, and `monitor`. Key creation only runs when user passes `--init-key` explicitly during `baseline create`. | **PASS** — Never silently generates a fallback secret or trusts unsigned baselines. |
| **Verify-Before-Parse Ordering** | `BaselineManager.verify_and_load` calls `verify_baseline_signature` (checking baseline leaf `lstat`, key resolution, `.sig` leaf `lstat` <= 64 KiB, baseline <= 100 MiB, and HMAC-SHA-256 match) **prior** to calling `validate_and_parse_baseline`. | **PASS** — Tampered JSON is never parsed by `json.loads`. |
| **File Digest Algorithm** | `hash_file` uses `hashlib.sha256()` exclusively over read-only chunked reads (`DEFAULT_CHUNK_SIZE = 65_536`, capped at `MAX_CHUNK_SIZE = 16 MiB`). | **PASS** — Bounded memory even for multi-gigabyte files. |

### B. Filesystem Security & TOCTOU (`sentinel_fim/crypto/hasher.py`, `sentinel_fim/core/scanner.py`, `sentinel_fim/monitoring/watcher.py`)

| Control Under Review | Verified Implementation | Assessment & Limitations |
| :--- | :--- | :--- |
| **Open Flags & Non-Mutation** | `_open_readonly_binary` opens targets with `"rb"` (and attaches `os.O_NOFOLLOW` via custom opener when `follow_symlinks=False` on platforms defining `os.O_NOFOLLOW`). Never writes/truncates monitored files. | **PASS (POSIX `O_NOFOLLOW`; Windows limitation documented)** — Windows lacks kernel `O_NOFOLLOW` in standard Win32 CRT `open`; mitigated via `os.lstat`, junction checks, and post-open `os.fstat`. |
| **TOCTOU Race Detection** | `hash_file` captures `pre_stat = _stat_target(...)`, checks `fd_stat = os.fstat(fd)` (`S_ISREG`, `(st_dev, st_ino)` equality), tracks `bytes_read`, and compares `post_stat` + `path_post_stat` size, `bytes_read`, inode, and `st_mtime_ns` -> `HashStatus.CHANGED_DURING_HASH`. | **PASS (with physical kernel limit)** — Reliably catches concurrent writes/replacements/deletions during hashing; a privileged attacker who alters bytes in place *and* restores exact size and `st_mtime_ns` mid-read can evade single-pass stat checks (future scans against baseline still catch digest mismatch). |
| **Symlink, Junction & Boundary Checks** | `follow_symlinks: false` default skips symlinks and Windows NTFS junctions via `is_junction_path` (supporting Python `3.12+` `Path.is_junction()` and Python `3.11` `st_reparse_tag == IO_REPARSE_TAG_MOUNT_POINT`). When `follow_symlinks=True`, `resolve(strict=True)` targets must pass `is_relative_to` boundary checks; broken/cyclic links emit errors. | **PASS (Phase 8 improved Python 3.11 junction support)** — Unprivileged Windows tests simulate junctions/symlinks via deterministic `lstat` / `os.scandir` / `_is_junction` fixtures because `SeCreateSymbolicLinkPrivilege` is unavailable unprivileged. |

### C. SQLite Persistence Security (`sentinel_fim/storage/audit.py`, `sentinel_fim/storage/events.py`)

| Control Under Review | Verified Implementation | Assessment & Limitations |
| :--- | :--- | :--- |
| **Connection & Transaction Safety** | `_AutoCloseConnection(sqlite3.Connection)` commits/rolls back and calls `self.close()` on exiting every `with` context; `threading.RLock()` serializes store operations; `PRAGMA busy_timeout = 15000;` and `PRAGMA journal_mode = WAL;` are set cleanly. | **PASS** — Concurrent multi-threaded audit/event writes (`test_concurrent_sqlite_writes_safe`) succeeded with zero lock errors and full integrity. |
| **Physical & Schema Integrity Checks** | `verify_sqlite_integrity` opens DB read-only (`?mode=ro`), executes `PRAGMA quick_check(1)` or `PRAGMA integrity_check`, and checks `schema_metadata.storage_schema_version` (`CURRENT_STORAGE_SCHEMA_VERSION = "2"`), refusing corrupted DBs or newer unsupported schemas (`> 2`) via `DatabaseIntegrityError`. | **PASS** — Prevents silent corruption or schema downgrade overwrite. |
| **Read-Only Query Enforcement & SQLi** | All read methods use parameterized `?` SQL placeholders, `connect_sqlite(..., read_only=True)` (`?mode=ro` URI + `PRAGMA query_only = ON`), `validate_query_limit` (`<= 10_000`), and `safe_json_loads`. Report commands never call `initialize()` or alter DB bytes. | **PASS** — Confirmed byte-for-byte identical DB and baseline files before and after `report` commands. |
| **Trust Boundary of Local SQLite DB** | Integrity pragmas detect file corruption/malformed schemas only; SQLite tables are **not** HMAC-signed. | **HONEST LIMITATION** — A local attacker who holds write permissions to the SQLite database file can edit/delete historical rows directly unless logs are also shipped to an external append-only SIEM/WORM collector. |

### D. Configuration, Logging, Alerts & Report Hardening

| Control Under Review | Verified Implementation | Assessment |
| :--- | :--- | :--- |
| **Config & CLI Validation** | `load_json_config_object` caps configs at `1 MiB` and rejects symlinks/non-regular files; `require_bool_setting` prevents `"false"` -> `True`; `load_runtime_settings` checks strict types, `math.isfinite`, `parse_severity`, and `logging` fields (`file_path`/`file`, `level`, `max_bytes`, `backup_count`). CLI enforces `MAX_CHUNK_SIZE`, `MAX_QUEUE_SIZE_LIMIT`, `MAX_DEBOUNCE_SECONDS`, `MAX_SCAN_INTERVAL_SECONDS`, and `MAX_REPORT_LIMIT`. | **PASS** |
| **Log Injection Neutralization** | `LogSanitizingFormatter` removes ANSI/CSI escapes and escapes `\r`, `\n`, `\t`, and control bytes across message and logger name fields; `--log-file` rejects NUL bytes and leaf symlinks. | **PASS** |
| **CSV & Markdown Injection Protection** | `sanitize_csv_cell` prepends `'` to formula triggers (`=`, `+`, `-`, `@`, `\t`, `\r`); `sanitize_markdown_text` strips ANSI/control chars/newlines and escapes `&`, `<`, `>`; `markdown_code_span` computes dynamic multi-backtick fences. | **PASS** |
| **Protected Report Export Refusal** | `export_report_file` blocks leaf symlinks, protected suffixes (`.sig`, `.key`, `.secret`, `.db`, `.sqlite*`, WAL/SHM/journal), configured/default assets, AND any baseline/signature paths recorded inside the target SQLite database (`detection_runs`, `monitoring_sessions`, `baseline_audit_log`), even without `--config`. | **PASS (Fixed & verified in Phase 8)** |

### E. Dependency Vulnerability Audit (`requirements.txt`, `.venv`)

- **Runtime & Test Dependencies Declared (`requirements.txt`):** `watchdog>=4.0.0` (installed: `7.1.1`), `pytest>=8.0.0` (installed: `9.2.0`).
- **Transitive Packages Installed (`pip list`):** `colorama 0.4.6`, `iniconfig 2.3.1`, `packaging 26.4`, `pip 26.2.2`, `pluggy 1.7.0`, `Pygments 2.21.0`.
- **Integrity Verification (`pip check`):** `No broken requirements found.` (`exit=0`).
- **Vulnerability Scanner (`pip-audit` / `safety`):** **`NOT TESTED`** — Neither `pip-audit` nor `safety` is installed in `.venv`, and the execution sandbox has no outbound network access to query PyPI/OSV advisory databases. Sentinel FIM makes **no claim** that installed third-party versions are free of published CVEs; run `pip install pip-audit && pip-audit -r requirements.txt` on an online workstation or CI before production release.

---

## 3. Defects Discovered & Remediated in Phase 8

1. **`report export --db` Protected Baseline Omission Without `--config` (`sentinel_fim/cli.py`, `sentinel_fim/reporting/generator.py`):**
   - *Discovery:* Phase 8 end-to-end testing invoked `report export --db <custom.db> --overwrite -o <custom_baseline.json>` without passing `--config`. Because `_handle_report` only checked default paths when `settings is None`, `export_report_file` allowed overwriting custom `baseline.json` and `.sig` files.
   - *Remediation:* Added `_PROTECTED_REPORT_SUFFIXES` (`.sig`, `.key`, `.secret`, `.db`, `.sqlite*`, WAL/SHM/journal) and automatic DB-baseline lookup across `report` records and unfiltered `event_store`/`audit_store` history so protected assets cannot be clobbered regardless of whether `--config` is passed.
   - *Verification:* Added direct CLI `--db`-without-`--config` assertions in `tests/test_security_hardening.py::test_report_export_refuses_protected_assets_and_symlinks`; verified `122/122 passed`.

2. **Config `logging.file_path` vs `logging.file` Validation Mismatch (`sentinel_fim/core/config.py`):**
   - *Discovery:* Code review compared `config/config.example.json` (`"logging": {"file_path": ...}`) with `load_runtime_settings` (`if "file" in logging_cfg`), revealing `"file_path"` skipped type/NUL validation.
   - *Remediation:* Validated both `"file_path"` and `"file"` keys cleanly via `_require_non_empty_str`.
   - *Verification:* Added `test_example_config_and_logging_file_path_validated` in `tests/test_security_hardening.py`.

3. **Python 3.11 Windows NTFS Junction Support (`sentinel_fim/core/scanner.py`, `sentinel_fim/monitoring/watcher.py`):**
   - *Discovery:* Cross-platform/Python 3.11 review noted `Path.is_junction()` was introduced in Python 3.12, meaning Python 3.11 Windows environments would silently miss NTFS junctions; additionally `watcher.py` duplicated `_is_junction`.
   - *Remediation:* Added shared `is_junction_path` in `scanner.py` with Python 3.11 `os.lstat` `st_reparse_tag == IO_REPARSE_TAG_MOUNT_POINT` fallback and reused it in `watcher.py`.
   - *Verification:* Added `test_ntfs_junction_python311_reparse_tag_fallback` in `tests/test_security_hardening.py`.

---

## 4. Security Non-Claims & Operational Boundaries

Sentinel FIM is a **defensive file integrity monitoring tool**, **not** an antivirus scanner, Endpoint Detection & Response (EDR) agent, kernel rootkit detector, or Intrusion Prevention System (IPS):
- Does **not** scan file contents for malware signatures or block file writes at kernel level.
- Does **not** prevent compromise by an attacker holding root/Administrator privileges on the same host with access to the HMAC secret key and SQLite database.
- Does **not** provide tamper-proof SQLite history; historical alerts require off-host forwarding or OS-level immutability for forensic non-repudiation.
- Integrity alerts report **observed state drift** and **never** prove malicious compromise on their own.
