# Sentinel FIM — Phase 3 Implementation Report

**Phase:** Phase 3 — Baseline Management Engine
**Date:** 2026-11-29
**Completion Status:** **COMPLETE** (awaiting explicit user approval before starting Phase 4)

---

## 1. Implementation Summary

Implemented a fail-closed, HMAC-SHA-256-authenticated Baseline Management Engine with atomic persistence, strict JSON schema/path validation, controlled confirmed updates with prior-baseline backup preservation, SQLite audit logging, and full CLI integration (`baseline create`, `baseline verify`, `baseline show`, `baseline update`).

- **Phase 4+ subsystems left untouched:** `sentinel_fim/detection/`, `sentinel_fim/monitoring/`, `sentinel_fim/alerts/`, and `sentinel_fim/reporting/` remain placeholder packages.
- **Git untouched:** No Git commits, merges, pushes, or branch changes were performed.

---

## 2. Files Created & Modified

### Created Files
- `sentinel_fim/baseline/manager.py` — `BaselineManager`, `BaselineDocument`, `BaselineEntry`, `BaselineHistoryEntry`, `BaselineVerificationResult`, `BaselineVerificationStatus`, `validate_and_parse_baseline`, atomic dual-file writes, creation, verified loading, and controlled updates.
- `sentinel_fim/security/baseline_integrity.py` — Detached HMAC-SHA-256 signing/verification (`compute_hmac_sha256`, `verify_hmac_bytes`, `verify_baseline_signature`), external secret resolution (`resolve_hmac_secret`), 256-bit key generation (`generate_hmac_secret_file`), and `atomic_write_bytes`.
- `sentinel_fim/storage/audit.py` — SQLite `BaselineAuditStore` recording `baseline_created`, `baseline_verified`, `baseline_verification_failed`, `baseline_updated`, `baseline_rejected`, and `key_unavailable` events.
- `sentinel_fim/core/config.py` — Shared `load_runtime_settings` and `build_scanner_from_settings` for monitoring, baseline, and storage configuration.
- `docs/BASELINE_MANAGEMENT.md` — Architecture, JSON schema, HMAC verification, key management, controlled updates, threat model, limitations, and CLI usage guide.
- `tests/test_baseline_integrity.py` — HMAC-SHA-256, constant-time compare, key resolution, and signature error tests (4 test functions).
- `tests/test_baseline.py` — Baseline creation, loading, tamper detection, schema validation, empty dir, incomplete scan rejection, atomic write rollback, controlled update, audit DB, and CLI lifecycle tests (8 test functions).
- `PHASE_3_IMPLEMENTATION_REPORT.md` — This completion report.

### Modified Files
- `sentinel_fim/baseline/__init__.py` — Exported Phase 3 baseline manager, models, exceptions, and validator.
- `sentinel_fim/security/__init__.py` — Exported HMAC baseline integrity functions and exceptions.
- `sentinel_fim/storage/__init__.py` — Exported `BaselineAuditStore`, `BaselineAuditEventType`, and `AuditEventRecord`.
- `sentinel_fim/core/models.py` — Added `roots: list[str]` field to `ScanResult` so empty monitored directories retain root metadata.
- `sentinel_fim/core/scanner.py` — Populated `ScanResult.roots` during `DirectoryScanner.scan()`.
- `sentinel_fim/cli.py` — Replaced the Phase 1 `baseline` placeholder with nested `baseline create|verify|show|update` subcommands and updated `status`.
- `tests/test_foundation.py` — Updated `test_unimplemented_commands_fail_safely` to `["scan", "monitor", "report"]` and added `test_cli_baseline_without_subcommand_prints_help`.
- `docs/PROJECT_STRUCTURE.md` — Updated project tree and module responsibilities through Phase 3.

---

## 3. Baseline Architecture

1. **Creation (`BaselineManager.create_baseline`):**
   - Consumes a verified, error-free `ScanResult` from Phase 2 (`roots_scanned == roots_configured`, zero `ScanError`s).
   - Refuses to overwrite an existing baseline (`BaselineExistsError`).
   - Records `schema_version = "1.0"`, `baseline_version = 1`, `algorithm = "sha256"`, `created_at`, `updated_at`, `monitored_roots`, sorted `entries` (with relative paths, SHA-256 digests, sizes, timestamps, file type, extension), and `history`.
   - Writes both `baseline.json` and detached `baseline.json.sig` atomically via sibling temp files (`os.fsync` + `os.replace`).
2. **Loading & Verification (`BaselineManager.verify_and_load`):**
   - Checks baseline existence, secret availability, signature presence/format, and HMAC-SHA-256 digest over exact raw file bytes **before** parsing JSON.
   - Validates JSON syntax, required fields, `schema_version` (`"1.0"`), `algorithm` (`"sha256"`), unique `(root_path, relative_path)` pairs, and safe relative paths without traversal/NUL/drive prefixes.
3. **Controlled Updates (`BaselineManager.update_baseline`):**
   - Requires explicit `confirm=True` (`--confirm` on CLI).
   - Verifies existing baseline HMAC and schema before replacing.
   - Archives the verified prior baseline + `.sig` under `backups/` (`<stem>.v<old_version>.<timestamp>.json` + `.sig`).
   - Increments `baseline_version`, preserves original `created_at`, records update timestamp and backup path in `history`, and restores previous baseline bytes if replacement fails mid-write.
4. **Audit History (`BaselineAuditStore`):**
   - Persists all 6 baseline lifecycle/security events to SQLite `baseline_audit_log` without recording secret material.

---

## 4. HMAC Security Implementation

- **Algorithm:** HMAC-SHA-256 (`hmac.new(..., hashlib.sha256)`) stored in a detached `<baseline>.sig` JSON file; no secret is ever embedded in `baseline.json` or printed/logged.
- **Constant-Time Verification:** Uses `hmac.compare_digest()` over raw digest bytes.
- **Key Management:** Resolves secrets (`>= 16` bytes enforced) from environment variable (`SENTINEL_FIM_HMAC_SECRET` by default) or external key file (`secrets/hmac.key` or `--key-file`). Explicit `--key-file` suppresses ambient env fallback (`prefer_key_file=True`). `--init-key` generates a 256-bit random hex key via `secrets.token_hex(32)` with `0o600` mode on POSIX without overwriting existing keys.

---

## 5. CLI Commands

- `python main.py baseline create --path <dir> [--init-key] [--baseline-file ...] [--key-file ...] [--audit-db ...] [--config ...] [--json]`
- `python main.py baseline verify [--baseline-file ...] [--key-file ...] [--audit-db ...] [--config ...] [--json]`
- `python main.py baseline show [--baseline-file ...] [--key-file ...] [--audit-db ...] [--config ...] [--json]` (refuses display if HMAC/schema verification fails)
- `python main.py baseline update --path <dir> --confirm [--backup-dir ...] [--baseline-file ...] [--key-file ...] [--audit-db ...] [--config ...] [--json]`

---

## 6. Automated Test Results

Executed after the final code edit using `D:\SENTINEL FIM\.venv\Scripts\python.exe` (Python `3.15.2`):

- **Dependency Health Check (`python -m pip check`):** `No broken requirements found.` (exit code `0`)
- **Full Pytest Suite (`python -m pytest -ra`):** **83 passed in 2.16s** (exit code `0`, 0 failed, 0 skipped)
  - `tests/test_foundation.py`: 38 passed
  - `tests/test_hasher.py`: 19 passed
  - `tests/test_scanner.py`: 14 passed
  - `tests/test_baseline_integrity.py`: 4 passed
  - `tests/test_baseline.py`: 8 passed

### Live CLI Verification Results
- `main.py --help` → exit code `0`
- `main.py baseline --help` → exit code `0`
- `main.py baseline create --path <temp_monitored> --init-key ...` → exit code `0`, generated 256-bit key file, created v1 baseline (`1` entry), logged `baseline_created`
- `main.py baseline verify ...` → exit code `0`, `[VERIFIED] (verified) Baseline v1 verified successfully.`, logged `baseline_verified`
- Tampered `baseline.json` (`app.conf` → `evil.conf`) + `main.py baseline verify ...` → exit code `1`, `[FAILED] (invalid_signature)`, logged `baseline_verification_failed`
- Restored baseline + `main.py baseline update --path ...` (without `--confirm`) → exit code `1`, `Error: Baseline update requires explicit --confirm flag.`, logged `baseline_rejected`
- `main.py baseline update --path ... --confirm` → exit code `0`, updated baseline to `v2` (`2` entries), preserved v1 backup in `backups/`, logged `baseline_updated`

---

## 7. Security Tests

Verified in automated tests (`tests/test_baseline_integrity.py`, `tests/test_baseline.py`):
- Constant-time `hmac.compare_digest` invocation spy test.
- Rejection of missing signature, malformed signature JSON, unsupported signature algorithm, tampered baseline content, wrong key, missing key, and short keys (`< 16` bytes).
- Rejection of malformed JSON, missing required fields, unsupported schema version (`"99.0"`), unsupported algorithm (`"md5"`), duplicate paths, path traversal (`../`, `C:\`, `/abs`, NUL bytes), and incomplete scans.
- Atomic write failure rollback preserving existing v1 baseline and cleaning up `.tmp` files.
- Verified secret redaction in `SecretResolution.__repr__`, CLI stdout, and SQLite audit logs, plus immutability of monitored files (`st_mtime_ns` unchanged).

---

## 8. Known Limitations

1. **Trust Boundary of Local HMAC Key:** Separate HMAC protection holds only while an attacker cannot read or modify the external HMAC secret (`secrets/hmac.key` or `SENTINEL_FIM_HMAC_SECRET`). Local root/admin compromise grants access to both the key and baseline.
2. **Windows POSIX Mode Bits:** `os.chmod(..., 0o600)` does not restrict multi-user NTFS ACLs on Windows the way it does on POSIX; production Windows deployments require explicit NTFS ACL hardening on the key file and `secrets/` directory.
3. **Dual-File Atomic Boundary:** `baseline.json` and `baseline.json.sig` are replaced sequentially via `os.replace` with rollback on exception; a sudden OS crash between the two `os.replace` calls is safely detected on next load as `invalid_signature` rather than silently trusted.

---

## 9. Remaining Issues

- **Git repository not initialized:** `.git` absent; no Git operations performed.
- **Deferred Phases 4–8:** Change detection engine (`detection/`), real-time Watchdog monitoring (`monitoring/`), alerts and full reporting (`alerts/`, `reporting/`), general security hardening (`security/`), and final CI/documentation remain pending subsequent phases.

---

## 10. Phase Completion Status

**Phase 3 is COMPLETE.** All Phase 3 deliverables, security controls, documentation, and verification checks passed (83/83 tests passing, 0 failed, 0 skipped). Stopping here and awaiting explicit user approval before beginning Phase 4.
