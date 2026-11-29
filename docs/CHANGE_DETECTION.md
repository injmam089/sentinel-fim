# Sentinel FIM — Change Detection Engine (Phase 4)

## 1. Architecture Overview

The Change Detection Engine (`sentinel_fim/detection/engine.py`) compares live filesystem scan snapshots (`ScanResult`, Phase 2) against HMAC-verified baselines (`BaselineVerificationResult` / `BaselineManager`, Phase 3) and persists detection runs and events into SQLite (`sentinel_fim/storage/events.py`).

### Trust & Safety Guarantees
1. **Verified Baseline Required:** `ChangeDetectionEngine` refuses to run unless the baseline has passed `BaselineManager.verify_and_load()` (`verified == True` and valid HMAC-SHA-256 + schema).
2. **Read-Only & Non-Mutating:** Monitored files are never modified, and baselines are never updated automatically when changes are detected.
3. **False-Deletion Prevention:** Missing scan entries covered by a scan error (`PermissionError`, `changed_during_hash`, `missing_root`, boundary violation) or belonging to an unscanned root are classified as **`INCONCLUSIVE`** rather than falsely reported as `DELETED`.

---

## 2. Comparison Algorithm

1. **Precondition Check:** Validate `verification.verified is True` and `verification.document is not None`; reject otherwise (`BaselineVerificationError`).
2. **Baseline Evaluation:** Index scanned files by normalized `(root_path, relative_path)`:
   - Matching path + identical SHA-256 → `UNCHANGED` (`info`)
   - Matching path + differing SHA-256 → `MODIFIED` (`medium`)
   - Duplicate normalized path collision in scan → `INCONCLUSIVE` (`medium`)
   - Path missing from scan results:
     - Covered by any `ScanError` (exact file match, parent directory match, or root match) → `INCONCLUSIVE` (`medium`)
     - Entry's `root_path` absent from `scan_result.roots` → `INCONCLUSIVE` (`medium`)
     - Otherwise → candidate `DELETED`
3. **New File Identification:** Scanned files not matching any baseline `(root_path, relative_path)` become candidate `CREATED`.
4. **Conservative Rename / Move Correlation:** Non-empty (`size_bytes > 0`) candidate `DELETED` and `CREATED` files are grouped by SHA-256:
   - **Unique 1-to-1 match** (1 deleted, 1 created, hash not present among existing unchanged/modified files) → `LIKELY_RENAMED` (`low`, `heuristic_unique_sha256_match`)
   - **Ambiguous match** (multiple deleted, multiple created, or duplicate content present elsewhere) → emit `RENAME_CANDIDATE` (`low`, `ambiguous_duplicate_sha256_match`) **and** keep the individual entries visible as `DELETED` and `CREATED` with candidate hints in `details`.
   - **0-byte empty files** → never matched as renames by hash (stay `DELETED` / `CREATED`).
5. **Unbaselined Errors:** Scan errors for paths not in the baseline (e.g., unreadable newly added files or boundary violations) emit `INCONCLUSIVE` events so errors are never suppressed.

---

## 3. Event Classifications & Severity Policy

| Event Type | Trigger Condition | Default Severity | Claims Malicious Activity? |
| :--- | :--- | :---: | :--- |
| `unchanged` | Path and SHA-256 match verified baseline | `info` | No |
| `created` | File present in scan, absent from baseline | `low` | No — requires review |
| `likely_renamed` | Unique non-empty 1-to-1 SHA-256 correlation | `low` | No — heuristic match |
| `rename_candidate` | Ambiguous duplicate-hash correlation | `low` | No — uncertain candidate |
| `deleted` | Verified scan confirmed file absent | `medium` | No — requires review |
| `modified` | File present in both, SHA-256 differs | `medium` | No — requires review |
| `inconclusive` | Permission error, mid-hash change, unscanned root, or scan error | `medium` | No — verification incomplete |

Severities reflect **operational triage priority**, never confirmed intrusion or malware assertions.

---

## 4. Rename Detection Limitations

1. **Heuristic (Post-Hoc Snapshot Comparison):** Phase 4 compares independent point-in-time scans without OS kernel rename events (`Watchdog` comes in Phase 5). Therefore renames are always labeled `likely_renamed` or `rename_candidate` rather than guaranteed OS-level moves.
2. **Renamed + Edited Simultaneously:** If a file is both renamed/moved *and* modified, its SHA-256 changes, so post-hoc comparison classifies it as `DELETED` (old path) + `CREATED` (new path).
3. **Duplicate File Contents:** When identical content exists in multiple files, any correlation is explicitly marked ambiguous (`RENAME_CANDIDATE`) so uncertainty is never disguised as certainty.
4. **Empty Files:** 0-byte files share the empty SHA-256 digest and are never correlated as renames.

---

## 5. Inconclusive Events & False-Positive Considerations

- **Why `INCONCLUSIVE` Exists:** Treating an unreadable file or failed `os.scandir` directory as `DELETED` produces high-impact false deletion alerts. `ChangeDetectionEngine` cross-references file, directory, and root paths against `ScanError`s and `scan_result.roots` to preserve accurate uncertainty.
- **Legitimate Changes Trigger Findings:** Software updates, log rotation, or editor saves outside configured `exclusions` legitimately alter SHA-256 digests and appear as `MODIFIED` / `CREATED` / `DELETED`. Baselines are never updated automatically; authorized updates require explicit `baseline update --confirm`.

---

## 6. CLI Usage & Exit Codes

```powershell
# Scan default monitored roots (from verified baseline or --config)
.venv\Scripts\python.exe main.py scan --path ./monitored

# Emit structured JSON report
.venv\Scripts\python.exe main.py scan --path ./monitored --json

# Scan using configuration file paths, baseline, HMAC key, and SQLite DB
.venv\Scripts\python.exe main.py scan --config config/config.example.json

# Display unchanged files in text output and skip DB persistence
.venv\Scripts\python.exe main.py scan --path ./monitored --include-unchanged --no-save
```

### Exit Codes
- `0` — Baseline verified and **zero changes / zero inconclusive / zero scan errors** detected.
- `2` — Baseline verified and **changes, rename candidates, inconclusive files, or scan errors** detected.
- `1` — **Refused or failed** (tampered/missing/unsigned baseline, HMAC key unavailable, invalid config or arguments).

---

## 7. Security Limitations

- **Snapshot Blind Spot:** Changes occurring and reverted entirely between two `scan` invocations are not seen until Phase 5 real-time Watchdog monitoring is added.
- **Same-Host Trust Boundary:** Detection relies on the external HMAC secret remaining uncompromised (see `docs/BASELINE_MANAGEMENT.md`).
- **Exclusions Blind Spot:** Paths excluded in scanner configuration are intentionally omitted from both baselines and change detection.
