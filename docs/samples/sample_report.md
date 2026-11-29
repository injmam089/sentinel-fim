# Sentinel FIM — Integrity & Alert Report

- **Generated At (UTC):** `2026-11-28T21:00:54.098710+00:00`
- **Generator:** Sentinel FIM v0.1.0 (Report Schema v1.0)
- **Applied Filters:** `since=all`, `until=all`, `min_severity=all`, `deduplicate=True`

## 1. Executive Summary (Observed Facts)

- **Total Alerts:** 6 (from 27 matching detection event(s))
- **Detection Runs:** 6
- **Monitoring Sessions:** 1
- **Inconclusive Verifications:** 0
- **Monitoring / Baseline Health Alerts:** 0

> **Note on Interpretation:** Integrity alerts record observed filesystem state drift or verification anomalies against an authenticated baseline. An alert alone does **not** prove malicious compromise.

## 2. Monitoring Period & Scope

- **Earliest Observed Record:** `2026-11-28T21:00:47.280758+00:00`
- **Latest Observed Record:** `2026-11-28T21:00:51.507280+00:00`
- **Monitored Roots Recorded:** `/demo/sentinel-fim/watched`

## 3. Severity Breakdown

| Severity | Count |
| :--- | ---: |
| CRITICAL | 0 |
| HIGH | 0 |
| MEDIUM | 3 |
| LOW | 3 |
| INFO | 0 |

## 4. Event-Type Breakdown

| Event Type | Alert Count |
| :--- | ---: |
| `CREATED` | 2 |
| `DELETED` | 1 |
| `LIKELY_RENAMED` | 1 |
| `MODIFIED` | 2 |

## 5. Observed Integrity & Monitoring Alerts

### [MEDIUM] MODIFIED — `app.conf`
- **Alert ID:** `alt-dc56bd359baf091e` | **Occurrences:** 5 | **Source:** `detection_event`
- **Window:** `2026-11-28T21:00:47.758999+00:00` to `2026-11-28T21:00:51.376929+00:00`
- **Run / Session:** `run=det-2bba09bfced0`, `session=mon-b243e853c62f`
- **Hashes:** `previous=f816a543835e4b679ceaf4b011bb82fcbc34a9aff1b917581d59e7ca51f05eed`, `current=8a8587a673dc4b9e5bb7041cc24704cb1685414552f70818c7f4e7da9a822f07`
- **Observed Fact:** File 'app.conf' differs in SHA-256 fingerprint from the verified baseline (integrity drift observed; not proof of malicious activity).

### [MEDIUM] MODIFIED — `keep.txt`
- **Alert ID:** `alt-4faf2816f1431a05` | **Occurrences:** 3 | **Source:** `detection_event`
- **Window:** `2026-11-28T21:00:50.503971+00:00` to `2026-11-28T21:00:51.376929+00:00`
- **Run / Session:** `run=det-2bba09bfced0`, `session=mon-b243e853c62f`
- **Hashes:** `previous=25f5c156927ae1e8d5356154caed4dab95e4f753c58bf27f7c3f2713e6fd79f5`, `current=03a2dc5ee6cc68ea2453824271dc13cade91b45212920d88f8d3bca43b113962`
- **Observed Fact:** File 'keep.txt' differs in SHA-256 fingerprint from the verified baseline (integrity drift observed; not proof of malicious activity).

### [MEDIUM] DELETED — `obsolete.txt`
- **Alert ID:** `alt-a2445969c8e6a616` | **Occurrences:** 5 | **Source:** `detection_event`
- **Window:** `2026-11-28T21:00:47.758999+00:00` to `2026-11-28T21:00:51.376929+00:00`
- **Run / Session:** `run=det-2bba09bfced0`, `session=mon-b243e853c62f`
- **Hashes:** `previous=1e7ae22e335c206974f56a58372f34a490804bf2580b4f67c72cf0a0188c498e`, `current=N/A`
- **Observed Fact:** Previously baselined file 'obsolete.txt' is absent from a verified scan of its monitored root.

### [LOW] CREATED — `live_event.txt`
- **Alert ID:** `alt-89db1c087384a110` | **Occurrences:** 4 | **Source:** `detection_event`
- **Window:** `2026-11-28T21:00:49.628002+00:00` to `2026-11-28T21:00:51.376929+00:00`
- **Run / Session:** `run=det-2bba09bfced0`, `session=mon-b243e853c62f`
- **Hashes:** `previous=N/A`, `current=861a8d17cd855744ee83ebbd85abdb6b52619ae3db528e00aedb8dc620f0682d`
- **Observed Fact:** New unbaselined file 'live_event.txt' was observed during verification.

### [LOW] LIKELY_RENAMED — `moved_ok.txt`
- **Alert ID:** `alt-9aa29e0455f87379` | **Occurrences:** 5 | **Source:** `detection_event`
- **Window:** `2026-11-28T21:00:47.758999+00:00` to `2026-11-28T21:00:51.376929+00:00`
- **Run / Session:** `run=det-2bba09bfced0`, `session=mon-b243e853c62f`
- **Hashes:** `previous=8a9dba48e6dd973041ce405d113ed13cacd206d52c41b2ec6e514835693d60e1`, `current=8a9dba48e6dd973041ce405d113ed13cacd206d52c41b2ec6e514835693d60e1`
- **Observed Fact:** File 'rename_me.txt' appears to have been moved or renamed to 'moved_ok.txt' based on a unique SHA-256 match.

### [LOW] CREATED — `new_script.py`
- **Alert ID:** `alt-a1aa5c852ae7bd2f` | **Occurrences:** 5 | **Source:** `detection_event`
- **Window:** `2026-11-28T21:00:47.758999+00:00` to `2026-11-28T21:00:51.376929+00:00`
- **Run / Session:** `run=det-2bba09bfced0`, `session=mon-b243e853c62f`
- **Hashes:** `previous=N/A`, `current=5acbbbde54749b74e9e360ef15bd895ba57a7160f335a86307960af3a1237e74`
- **Observed Fact:** New unbaselined file 'new_script.py' was observed during verification.

## 6. Inconclusive Events & Operational Limitations

- No inconclusive verification events matched the current filters.
- **Scope Limitation:** Reports reflect stored SQLite records only; files excluded from scanning or changes reverted between polls without Watchdog delivery are not reflected.
- **Baseline Integrity:** Report generation is read-only and never alters baselines, signatures, or historical evidence.

## 7. Recommended Defensive Investigation Actions (Advisory)

1. Verify whether an authorized patch, configuration edit, or application update modified this file.
2. Compare current file provenance and change logs before approving a baseline update.
3. Confirm whether removal or rotation of this file was planned.
4. Check recent system maintenance or deployment logs before updating the baseline.
5. Verify whether this file creation corresponds to an authorized deployment or user action.
6. If legitimate and expected, review and run 'baseline update --confirm' after validation.
7. Confirm with the system owner whether the file move or rename was authorized.
8. Update the baseline explicitly once the new path is confirmed.
