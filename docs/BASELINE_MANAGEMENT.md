# Sentinel FIM — Baseline Management & Integrity Protection (Phase 3)

## 1. Architecture Overview

Phase 3 separates baseline lifecycle operations, cryptographic integrity verification, and audit logging across dedicated modules:

- **`sentinel_fim/baseline/manager.py`** — Baseline creation from verified scan results, strict JSON schema/path validation, atomic dual-file persistence, verified loading, and controlled updates with version history and prior-baseline backups.
- **`sentinel_fim/security/baseline_integrity.py`** — Detached HMAC-SHA-256 signature generation and constant-time verification (`hmac.compare_digest`), external secret key resolution (environment variable or external key file), and cryptographically random key generation (`secrets.token_hex`).
- **`sentinel_fim/storage/audit.py`** — Lightweight SQLite audit history (`baseline_audit_log`) recording baseline lifecycle and security rejection events without storing secret material.

---

## 2. Baseline JSON Schema (`schema_version = "1.0"`)

A baseline document (`data/baseline.json`) stores trusted metadata and SHA-256 digests without any secret keys:

```json
{
  "schema_version": "1.0",
  "baseline_version": 1,
  "algorithm": "sha256",
  "created_at": "2026-11-29T01:30:00+00:00",
  "updated_at": "2026-11-29T01:30:00+00:00",
  "monitored_roots": [
    "D:\\watched"
  ],
  "entries": [
    {
      "relative_path": "sub/example.txt",
      "root_path": "D:\\watched",
      "sha256": "<64-hex-sha256>",
      "size_bytes": 128,
      "modified_timestamp": 1795894827.15,
      "modified_iso": "2026-11-29T01:30:00+00:00",
      "file_type": "regular_file",
      "extension": ".txt"
    }
  ],
  "history": [
    {
      "baseline_version": 1,
      "operation": "created",
      "timestamp": "2026-11-29T01:30:00+00:00",
      "entry_count": 1,
      "previous_baseline_backup": null
    }
  ]
}
```

### Schema Validation Rules
- Supported `schema_version`: `"1.0"` only (unsupported versions fail with `unsupported_version`).
- Supported `algorithm`: `"sha256"` only.
- `relative_path` values must be non-empty, relative, free of NUL bytes, free of drive prefixes, and free of `.` / `..` traversal segments.
- Duplicate `(root_path, relative_path)` pairs are rejected.
- Empty directories produce valid baselines with `"entries": []` and populated `"monitored_roots"`.
- Incomplete scans (`errors_count > 0` or `roots_scanned < roots_configured`) are rejected before writing.

---

## 3. HMAC-SHA-256 Verification & Detached Signature Format

Baseline authentication uses a detached signature file stored alongside the baseline (`<baseline_path>.sig`, e.g., `data/baseline.json.sig`):

```json
{
  "algorithm": "hmac-sha256",
  "baseline_file": "baseline.json",
  "signature": "<64-hex-hmac-sha256>"
}
```

### Verification Order (Fail-Closed)
1. Confirm the baseline file exists (`missing_baseline` if absent).
2. Resolve the HMAC secret from external configuration (`key_unavailable` if missing or shorter than 16 bytes).
3. Confirm `.sig` exists and parses cleanly (`missing_signature` / `malformed_signature`).
4. Compute HMAC-SHA-256 over the exact raw baseline bytes on disk and compare with `hmac.compare_digest()` **before parsing or trusting any baseline JSON fields** (`invalid_signature` on mismatch).
5. Parse JSON and validate schema/version/algorithm/paths (`malformed_json`, `schema_invalid`, `unsupported_version`, `unsupported_algorithm`).

No silent fallback to an unverified or unsigned baseline is permitted. `baseline show` and `baseline update` both refuse to proceed unless HMAC and schema checks succeed.

---

## 4. Secret Key Management

- Secret keys are **never hardcoded** and **never stored inside the baseline JSON**.
- Secret resolution sources:
  1. Environment variable (default `SENTINEL_FIM_HMAC_SECRET`, configurable via `baseline.hmac_secret_env_var`).
  2. External key file (default `secrets/hmac.key`, configurable via `baseline.hmac_secret_file` or CLI `--key-file`).
- Keys must be at least 16 bytes (generated keys via `--init-key` / `generate_hmac_secret_file` use 32 random bytes from `secrets.token_hex(32)` = 256 bits of entropy, written atomically with `0o600` permissions on POSIX).
- Secret values are never logged or printed to stdout/stderr.

---

## 5. Controlled Updates & Audit History

### Controlled Updates (`baseline update --confirm`)
1. Requires explicit `--confirm` (`confirm=True`); unconfirmed updates fail immediately and record `baseline_rejected`.
2. Verifies the existing baseline and HMAC signature first; tampered, unsigned, or missing baselines cannot be overwritten via update.
3. Validates the new scan has zero errors.
4. Preserves the previous verified baseline and `.sig` in `<baseline_dir>/backups/<stem>.v<old_version>.<timestamp>.json` (+ `.sig`).
5. Increments `baseline_version`, preserves `created_at`, sets `updated_at`, appends to `history`, and atomically writes the new signed baseline + `.sig` (restoring prior bytes if interrupted mid-replacement).

### Audit History (`baseline_audit_log` in SQLite)
Every significant baseline event is recorded in `storage.database_path` (default `data/sentinel_fim.db`) and application logs:
- `baseline_created`
- `baseline_verified`
- `baseline_verification_failed`
- `baseline_updated`
- `baseline_rejected`
- `key_unavailable`

---

## 6. Threat Model & Key-Management Limitations

### What HMAC-SHA-256 Protects Against
- Accidental baseline corruption or truncation.
- Offline/unprivileged modification of baseline entries, timestamps, hashes, or version history by an attacker who does not possess the HMAC secret.
- Missing or stripped signature files (`missing_signature`).
- Untrusted path traversal or malformed schema payloads injected into baseline files.

### Honest Security Limitations (Trust Boundary)
1. **Local Secret Compromise Defeats HMAC:** A separate HMAC key protects baseline integrity **only while an attacker cannot read or modify that key**. If an attacker gains administrative/root access to the host (or the user account running Sentinel FIM) and reads `secrets/hmac.key` or `SENTINEL_FIM_HMAC_SECRET`, they can forge valid HMAC signatures for modified baselines.
2. **Same-Host Storage:** On a single-host deployment without hardware key isolation (HSM/TPM) or remote append-only log shipping, local SQLite audit logs and local key files share host privileges.
3. **Windows File Permissions:** `os.chmod(..., 0o600)` provides standard owner-only POSIX permissions on Linux/macOS; on Windows NTFS, equivalent strict isolation requires host NTFS ACL management outside Python's POSIX mode bits.
4. **Cross-Replacement Atomicity Window:** Both `baseline.json` and `baseline.json.sig` are written to sibling temp files with `os.fsync` and swapped via `os.replace`, with rollback on failure; however, a hard OS power cut strictly between the two `os.replace` calls could leave one file updated ahead of the other (which verification immediately catches as `invalid_signature` and refuses to trust).

---

## 7. CLI Usage Examples

```powershell
# 1. Create initial baseline and generate a 256-bit key file if none exists
.venv\Scripts\python.exe main.py baseline create --path ./watched --init-key

# 2. Verify baseline HMAC signature and schema
.venv\Scripts\python.exe main.py baseline verify

# 3. Inspect a verified baseline (refuses if tampered or unsigned)
.venv\Scripts\python.exe main.py baseline show

# 4. Perform an explicit, confirmed update (preserves previous baseline backup)
.venv\Scripts\python.exe main.py baseline update --path ./watched --confirm

# 5. Use a custom config file or environment secret
$env:SENTINEL_FIM_HMAC_SECRET = "<your-256-bit-secret>"
.venv\Scripts\python.exe main.py baseline verify --config config/config.example.json
```
