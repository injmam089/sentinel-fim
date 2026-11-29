"""Comprehensive tests for Phase 6 Alerts and Reporting Engine."""

from __future__ import annotations

import csv
import io
import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

import pytest

from sentinel_fim.alerts.engine import (
    AlertEngine,
    AlertSeverity,
    parse_severity,
    sanitize_metadata,
)
from sentinel_fim.baseline.manager import BaselineManager
from sentinel_fim.cli import main
from sentinel_fim.core.scanner import scan_paths
from sentinel_fim.detection.engine import ChangeDetectionEngine
from sentinel_fim.reporting.generator import (
    CSV_COLUMNS,
    REPORT_SCHEMA_VERSION,
    ReportFilter,
    ReportFormat,
    ReportService,
    export_report_file,
    render_csv,
    render_json,
    render_markdown,
)
from sentinel_fim.security.baseline_integrity import (
    DEFAULT_ENV_VAR,
    generate_hmac_secret_file,
    signature_path_for,
)
from sentinel_fim.storage.audit import (
    AuditEventRecord,
    BaselineAuditEventType,
    BaselineAuditStore,
)
from sentinel_fim.storage.events import (
    CURRENT_STORAGE_SCHEMA_VERSION,
    DetectionEventStore,
    MonitoringActivityRecord,
    StoredDetectionEvent,
)


def _det_event(
    *,
    row_id: int = 1,
    run_id: str = "det-run-1",
    event_id: str = "det-run-1-00001",
    event_type: str = "modified",
    file_path: str = "app/config.json",
    previous_path: str | None = None,
    previous_hash: str | None = "a" * 64,
    current_hash: str | None = "b" * 64,
    previous_size: int | None = 100,
    current_size: int | None = 120,
    ts: str = "2026-11-29T01:00:00+00:00",
    severity: str = "medium",
    verification_status: str = "sha256_hash_mismatch",
    details: dict[str, Any] | None = None,
) -> StoredDetectionEvent:
    return StoredDetectionEvent(
        id=row_id,
        run_id=run_id,
        event_id=event_id,
        event_type=event_type,
        file_path=file_path,
        previous_path=previous_path,
        previous_hash=previous_hash,
        current_hash=current_hash,
        previous_size=previous_size,
        current_size=current_size,
        detection_timestamp=ts,
        severity=severity,
        verification_status=verification_status,
        details=details or {},
    )


def test_severity_classification_for_all_supported_event_types() -> None:
    """Verify deterministic severity rules for every detection, monitoring, and audit event."""
    engine = AlertEngine()

    det_events = [
        _det_event(row_id=1, event_id="e1", event_type="unchanged", file_path="ok.txt", current_hash="a" * 64),
        _det_event(row_id=2, event_id="e2", event_type="created", file_path="new.txt", previous_hash=None),
        _det_event(row_id=3, event_id="e3", event_type="likely_renamed", file_path="dst.txt", previous_path="src.txt", current_hash="a" * 64),
        _det_event(row_id=4, event_id="e4", event_type="rename_candidate", file_path="dup_b.txt", previous_path="dup_a.txt", current_hash="a" * 64),
        _det_event(row_id=5, event_id="e5", event_type="deleted", file_path="gone.txt", current_hash=None),
        _det_event(row_id=6, event_id="e6", event_type="modified", file_path="edit.txt"),
        _det_event(row_id=7, event_id="e7", event_type="inconclusive", file_path="locked.txt", verification_status="inconclusive_permission_denied"),
        _det_event(row_id=8, event_id="e8", event_type="inconclusive", file_path="escape.txt", verification_status="inconclusive_outside_boundary"),
    ]
    mon_activity = [
        MonitoringActivityRecord(id=1, session_id="mon-1", timestamp="2026-11-29T01:01:00+00:00", record_type="event_processed", status="completed", path="D:\\w", details={"run_id": "det-run-1"}),
        MonitoringActivityRecord(id=2, session_id="mon-1", timestamp="2026-11-29T01:02:00+00:00", record_type="queue_dropped", status="queue_overload", path="D:\\w\\burst.txt", details={}),
        MonitoringActivityRecord(id=3, session_id="mon-1", timestamp="2026-11-29T01:03:00+00:00", record_type="observer_error", status="error", path="D:\\w", details={"message": "watch limit"}),
        MonitoringActivityRecord(id=4, session_id="mon-1", timestamp="2026-11-29T01:04:00+00:00", record_type="startup_refused", status="invalid_signature", path="baseline.json", details={}),
    ]
    audit_records = [
        AuditEventRecord(id=1, timestamp="2026-11-29T01:05:00+00:00", event_type=BaselineAuditEventType.BASELINE_VERIFICATION_FAILED, baseline_path="baseline.json", baseline_version=1, status="invalid_signature", details="mismatch"),
        AuditEventRecord(id=2, timestamp="2026-11-29T01:06:00+00:00", event_type=BaselineAuditEventType.BASELINE_REJECTED, baseline_path="baseline.json", baseline_version=1, status="confirmation_required", details="no confirm"),
    ]

    res = engine.generate_alerts(
        detection_events=det_events,
        monitoring_activity=mon_activity,
        audit_events=audit_records,
        include_unchanged=True,
        deduplicate=False,
    )

    by_eid = {a.event_id: a for a in res.alerts}
    assert by_eid["e1"].severity == AlertSeverity.INFO
    assert by_eid["e2"].severity == AlertSeverity.LOW
    assert by_eid["e3"].severity == AlertSeverity.LOW
    assert by_eid["e4"].severity == AlertSeverity.LOW
    assert by_eid["e5"].severity == AlertSeverity.MEDIUM
    assert by_eid["e6"].severity == AlertSeverity.MEDIUM
    assert by_eid["e7"].severity == AlertSeverity.MEDIUM
    assert by_eid["e8"].severity == AlertSeverity.HIGH
    assert by_eid["mon-act-2"].severity == AlertSeverity.HIGH
    assert by_eid["mon-act-3"].severity == AlertSeverity.HIGH
    assert by_eid["mon-act-4"].severity == AlertSeverity.CRITICAL
    assert by_eid["audit-1"].severity == AlertSeverity.CRITICAL
    assert by_eid["audit-2"].severity == AlertSeverity.HIGH

    # Verify session correlation from run_id -> session_id
    assert by_eid["e6"].session_id == "mon-1"
    # Verify non-malicious phrasing
    assert "not proof of malicious activity" in by_eid["e6"].explanation.lower()


def test_alert_deduplication_stable_ids_and_secret_redaction() -> None:
    """Verify stable alert IDs, deduplication across scans, and secret scrubbing."""
    engine = AlertEngine()

    e1 = _det_event(row_id=1, run_id="r1", event_id="r1-1", ts="2026-11-29T01:00:00+00:00", details={"hmac_secret": "TOPSECRET", "nested": {"signature": "sig123"}, "note": "ok"})
    e2 = _det_event(row_id=2, run_id="r2", event_id="r2-1", ts="2026-11-29T01:05:00+00:00")
    e3 = _det_event(row_id=3, run_id="r3", event_id="r3-1", ts="2026-11-29T01:10:00+00:00", previous_hash="b" * 64, current_hash="c" * 64)

    res1 = engine.generate_alerts(detection_events=[e1, e2, e3], deduplicate=True)
    res2 = engine.generate_alerts(detection_events=[e1, e2, e3], deduplicate=True)

    assert len(res1.alerts) == 2
    assert [a.alert_id for a in res1.alerts] == [a.alert_id for a in res2.alerts]

    coalesced = next(a for a in res1.alerts if a.occurrence_count == 2)
    assert coalesced.first_seen == "2026-11-29T01:00:00+00:00"
    assert coalesced.last_seen == "2026-11-29T01:05:00+00:00"
    assert coalesced.correlated_event_ids == ["r1-1", "r2-1"]

    # Check secret redaction across raw event sanitization
    scrubbed = sanitize_metadata({"hmac_secret": "abc", "token": "xyz", "safe": 42})
    assert scrubbed["hmac_secret"] == "***REDACTED***"
    assert scrubbed["token"] == "***REDACTED***"
    assert scrubbed["safe"] == 42
    serialized = json.dumps([a.to_dict() for a in res1.alerts])
    assert "TOPSECRET" not in serialized
    assert "sig123" not in serialized


def test_missing_and_malformed_sqlite_data_handled_safely(tmp_path: Path) -> None:
    """Verify malformed details_json, empty file_path, and bad timestamps do not crash."""
    db_path = tmp_path / "corrupt.db"
    store = DetectionEventStore(db_path)
    store.initialize()

    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO detection_events (
                run_id, event_id, event_type, file_path, previous_path,
                previous_hash, current_hash, previous_size, current_size,
                detection_timestamp, severity, verification_status, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "run-bad",
                "evt-bad-1",
                "custom_unknown_type",
                "",
                None,
                None,
                None,
                None,
                None,
                "not-a-timestamp",
                "medium",
                "unknown",
                "{corrupted json",
            ),
        )
        conn.commit()

    report = ReportService().build_report(event_store=store)
    assert report.summary["total_alerts"] == 1
    assert report.summary["data_warnings_count"] >= 2
    assert report.alerts[0].primary_path == "<unknown_path>"
    assert "malformed_details_json" in report.events[0].details


def test_json_csv_markdown_exports_unicode_escaping_and_overwrite_protection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify JSON schema, CSV RFC-4180 escaping with Unicode/commas/quotes, Markdown & atomic export."""
    db_path = tmp_path / "sentinel.db"
    store = DetectionEventStore(db_path)
    store.initialize()

    unusual_path = 'sub/weird, "quoted" file_安全_🔒.txt'
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO detection_events (
                run_id, event_id, event_type, file_path, previous_path,
                previous_hash, current_hash, previous_size, current_size,
                detection_timestamp, severity, verification_status, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "run-u",
                "evt-u-1",
                "modified",
                unusual_path,
                None,
                "1" * 64,
                "2" * 64,
                10,
                25,
                "2026-11-29T01:20:00+00:00",
                "medium",
                "sha256_hash_mismatch",
                json.dumps({"note": "line1, \"quoted\""}),
            ),
        )
        conn.commit()

    report = ReportService().build_report(event_store=store)

    # 1. JSON format check
    json_text = render_json(report)
    parsed_json = json.loads(json_text)
    assert parsed_json["report_schema_version"] == REPORT_SCHEMA_VERSION
    assert parsed_json["alerts"][0]["primary_path"] == unusual_path
    assert "limitations" in parsed_json

    # 2. CSV format check (UTF-8, header, proper escaping round-trip)
    csv_text = render_csv(report)
    rows = list(csv.reader(io.StringIO(csv_text)))
    assert tuple(rows[0]) == CSV_COLUMNS
    assert len(rows) == 2
    dict_rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert dict_rows[0]["primary_path"] == unusual_path
    assert dict_rows[0]["severity"] == "medium"

    # 3. Markdown format check
    md_text = render_markdown(report)
    assert "# Sentinel FIM — Integrity & Alert Report" in md_text
    assert "## 1. Executive Summary (Observed Facts)" in md_text
    assert "## 6. Inconclusive Events & Operational Limitations" in md_text
    assert "## 7. Recommended Defensive Investigation Actions (Advisory)" in md_text
    assert unusual_path in md_text

    # 4. Atomic export & overwrite protection
    out_json = tmp_path / "out" / "report.json"
    export_report_file(report, out_json, fmt=ReportFormat.JSON)
    assert out_json.is_file()
    saved_bytes = out_json.read_bytes()

    with pytest.raises(FileExistsError):
        export_report_file(report, out_json, fmt=ReportFormat.JSON, overwrite=False)

    # Simulated atomic write failure preserves existing file and leaves no temp files
    def _fail_replace(src: Any, dst: Any) -> None:
        raise OSError("Simulated replace failure")

    monkeypatch.setattr("os.replace", _fail_replace)
    with pytest.raises(OSError, match="Simulated replace failure"):
        export_report_file(report, out_json, fmt=ReportFormat.JSON, overwrite=True)

    monkeypatch.undo()
    assert out_json.read_bytes() == saved_bytes
    assert list(out_json.parent.glob("*.tmp")) == []


def test_time_range_severity_event_type_and_limit_filters(tmp_path: Path) -> None:
    """Verify timezone-aware --since/--until, --severity, --event-type, and --limit filters."""
    db_path = tmp_path / "filter.db"
    store = DetectionEventStore(db_path)
    store.initialize()

    with sqlite3.connect(db_path) as conn:
        samples = [
            ("r1", "e1", "created", "a.txt", "2026-11-29T01:00:00+00:00", "low"),
            ("r2", "e2", "modified", "b.txt", "2026-11-29T02:00:00+00:00", "medium"),
            ("r3", "e3", "deleted", "c.txt", "2026-11-29T03:00:00+00:00", "medium"),
        ]
        for run_id, eid, etype, path, ts, sev in samples:
            conn.execute(
                """
                INSERT INTO detection_events (
                    run_id, event_id, event_type, file_path, previous_path,
                    previous_hash, current_hash, previous_size, current_size,
                    detection_timestamp, severity, verification_status, details_json
                ) VALUES (?, ?, ?, ?, NULL, NULL, NULL, NULL, NULL, ?, ?, 'ok', '{}')
                """,
                (run_id, eid, etype, path, ts, sev),
            )
        conn.commit()

    # Mixed timezone filter (+02:00) matching strictly 02:00Z..03:00Z
    flt = ReportFilter.from_inputs(
        since="2026-11-29T03:30:00+02:00",  # == 01:30Z
        until="2026-11-29T03:30:00Z",
        min_severity="MEDIUM",
        event_types=["MODIFIED", "DELETED"],
        limit=1,
    )
    report = ReportService().build_report(event_store=store, report_filter=flt)
    assert len(report.alerts) == 1
    assert report.alerts[0].event_type == "DELETED"

    with pytest.raises(ValueError, match="later than"):
        ReportFilter.from_inputs(since="2026-11-29T05:00:00Z", until="2026-11-29T01:00:00Z")
    with pytest.raises(ValueError, match="Unsupported severity"):
        parse_severity("EXTREME")
    with pytest.raises(ValueError, match="positive integer"):
        ReportFilter.from_inputs(limit=0)


def test_empty_dataset_and_concurrent_sqlite_access(tmp_path: Path) -> None:
    """Verify empty database produces valid reports and concurrent reads/writes stay safe."""
    db_path = tmp_path / "concurrent.db"
    store = DetectionEventStore(db_path)
    store.initialize()
    assert store.get_schema_version() == CURRENT_STORAGE_SCHEMA_VERSION

    # Empty dataset checks
    empty_report = ReportService().build_report(event_store=store)
    assert empty_report.summary["total_alerts"] == 0
    assert json.loads(render_json(empty_report))["alerts"] == []
    csv_lines = render_csv(empty_report).strip().splitlines()
    assert len(csv_lines) == 1  # Header row only
    assert "No integrity or monitoring alerts matched" in render_markdown(empty_report)

    # Persist alerts idempotently & verify concurrent writer + reporter threads
    errors: list[Exception] = []

    def _writer() -> None:
        try:
            for i in range(15):
                store.record_monitoring_activity(
                    session_id="sess-conc",
                    record_type="queue_dropped",
                    status="queue_overload",
                    path=f"file_{i}.txt",
                    details={"i": i},
                )
        except Exception as exc:
            errors.append(exc)

    def _reader() -> None:
        try:
            service = ReportService()
            for _ in range(10):
                rep = service.build_report(event_store=store)
                store.persist_alerts(rep.alerts)
        except Exception as exc:
            errors.append(exc)

    t_write = threading.Thread(target=_writer)
    t_read = threading.Thread(target=_reader)
    t_write.start()
    t_read.start()
    t_write.join(timeout=5.0)
    t_read.join(timeout=5.0)

    assert errors == []
    assert len(store.list_alerts()) >= 1


def test_cli_report_commands_and_baseline_immutability(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify CLI `report summary|alerts|export` end-to-end and baseline preservation."""
    monkeypatch.delenv(DEFAULT_ENV_VAR, raising=False)
    watched = tmp_path / "watched"
    watched.mkdir()
    target = watched / "app.conf"
    target.write_bytes(b"v1")

    baseline_file = tmp_path / "data" / "baseline.json"
    key_file = tmp_path / "secrets" / "hmac.key"
    db_file = tmp_path / "data" / "sentinel.db"
    generate_hmac_secret_file(key_file)

    mgr = BaselineManager(key_file=key_file, prefer_key_file=True, audit_store=BaselineAuditStore(db_file))
    mgr.create_baseline(scan_paths(watched), baseline_file)

    baseline_before = baseline_file.read_bytes()
    sig_before = signature_path_for(baseline_file).read_bytes()

    # Generate real detection findings via Phase 4 scan
    target.write_bytes(b"v2-changed")
    (watched / "extra.txt").write_bytes(b"new-file")
    assert main(["scan", "--path", str(watched), "--baseline-file", str(baseline_file), "--key-file", str(key_file), "--audit-db", str(db_file)]) == 2
    capsys.readouterr()

    # 1. report summary
    assert main(["report", "summary", "--db", str(db_file)]) == 0
    sum_out = capsys.readouterr().out
    assert "Alerts: 2" in sum_out
    assert "MEDIUM=1" in sum_out
    assert "LOW=1" in sum_out

    # 2. report alerts with --severity MEDIUM
    assert main(["report", "alerts", "--db", str(db_file), "--severity", "MEDIUM", "--json"]) == 0
    alerts_payload = json.loads(capsys.readouterr().out)
    assert alerts_payload["total_alerts"] == 1
    assert alerts_payload["alerts"][0]["event_type"] == "MODIFIED"

    # 3. report export json / csv / markdown
    out_json = tmp_path / "reports" / "out.json"
    out_csv = tmp_path / "reports" / "out.csv"
    out_md = tmp_path / "reports" / "out.md"

    assert main(["report", "export", "--db", str(db_file), "--format", "json", "--output", str(out_json)]) == 0
    assert main(["report", "export", "--db", str(db_file), "--format", "csv", "--output", str(out_csv)]) == 0
    assert main(["report", "export", "--db", str(db_file), "--format", "markdown", "--output", str(out_md)]) == 0
    capsys.readouterr()

    assert out_json.is_file() and out_csv.is_file() and out_md.is_file()
    secret_text = key_file.read_text(encoding="utf-8").strip()
    for p in (out_json, out_csv, out_md):
        assert secret_text not in p.read_text(encoding="utf-8")

    # Overwrite protection in CLI
    assert main(["report", "export", "--db", str(db_file), "--format", "json", "--output", str(out_json)]) == 1
    assert "Refusing to overwrite" in capsys.readouterr().out

    # Missing database & invalid filter failure codes
    assert main(["report", "summary", "--db", str(tmp_path / "missing.db")]) == 1
    assert "not found" in capsys.readouterr().out
    assert main(["report", "alerts", "--db", str(db_file), "--since", "bad-date"]) == 1
    assert "Invalid ISO-8601" in capsys.readouterr().out

    # Baseline and signature strictly untouched
    assert baseline_file.read_bytes() == baseline_before
    assert signature_path_for(baseline_file).read_bytes() == sig_before
