"""Phase 7 security hardening and defensive reliability regression tests."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import sqlite3
import stat
import threading
from pathlib import Path
from typing import Any

import pytest

from sentinel_fim.alerts.engine import AlertEngine, AlertSeverity, SecurityAlert
from sentinel_fim.baseline.manager import (
    BaselineManager,
    BaselineValidationError,
    validate_and_parse_baseline,
)
from sentinel_fim.cli import main as cli_main
from sentinel_fim.core.config import load_runtime_settings
from sentinel_fim.core.scanner import (
    MAX_CONFIG_BYTES,
    DirectoryScanner,
    ExclusionRules,
    load_scanner_settings_from_config,
)
from sentinel_fim.crypto.hasher import MAX_CHUNK_SIZE, hash_file
from sentinel_fim.detection.engine import ChangeDetectionEngine
from sentinel_fim.logging_config import close_logger_handlers, configure_logging, get_logger
from sentinel_fim.monitoring.controller import (
    MAX_DEBOUNCE_SECONDS,
    MAX_QUEUE_SIZE_LIMIT,
    MonitoringConfig,
    MonitoringController,
)
from sentinel_fim.reporting.generator import (
    MAX_REPORT_LIMIT,
    ReportFilter,
    ReportFormat,
    ReportService,
    export_report_file,
    render_csv,
    render_markdown,
)
from sentinel_fim.security.baseline_integrity import (
    MAX_KEY_FILE_BYTES,
    MAX_SIGNATURE_FILE_BYTES,
    KeyUnavailableError,
    SecretResolution,
    SignatureVerificationStatus,
    compute_hmac_sha256,
    resolve_hmac_secret,
    serialize_signature_document,
    signature_path_for,
    validate_secret_bytes,
    verify_baseline_signature,
)
from sentinel_fim.storage.audit import (
    BaselineAuditEventType,
    BaselineAuditStore,
    DatabaseIntegrityError,
    MAX_QUERY_LIMIT,
)
from sentinel_fim.storage.events import DetectionEventStore

STRONG_SECRET = b"sentinel-phase7-strong-secret-key-256bit!"


def _make_fake_lstat(mode: int, size: int = 128) -> os.stat_result:
    return os.stat_result((mode, 1, 1, 1, 0, 0, size, 0.0, 0.0, 0.0))


def test_weak_and_low_entropy_hmac_secrets_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for bad_secret in (b"short", b"a" * 32, b"0000000000000000", b"abababababababab"):
        with pytest.raises(KeyUnavailableError):
            validate_secret_bytes(bad_secret, "test")

    key_file = tmp_path / "weak.key"
    key_file.write_bytes(b"zzzzzzzzzzzzzzzzzzzzzzzz\n")
    monkeypatch.delenv("SENTINEL_FIM_HMAC_SECRET", raising=False)
    with pytest.raises(KeyUnavailableError, match="diversity"):
        resolve_hmac_secret(key_file=key_file, prefer_key_file=True)


def test_oversized_and_symlink_key_files_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    oversized = tmp_path / "huge.key"
    oversized.write_bytes(b"abcd" * ((MAX_KEY_FILE_BYTES // 4) + 16))
    with pytest.raises(KeyUnavailableError, match="exceeds maximum"):
        resolve_hmac_secret(key_file=oversized, prefer_key_file=True)

    symlink_key = tmp_path / "symlink.key"
    symlink_key.write_bytes(STRONG_SECRET)
    real_lstat = os.lstat

    def _patched_lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if Path(path) == symlink_key:
            return _make_fake_lstat(stat.S_IFLNK | 0o777, len(STRONG_SECRET))
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", _patched_lstat)
    with pytest.raises(KeyUnavailableError, match="symbolic link"):
        resolve_hmac_secret(key_file=symlink_key, prefer_key_file=True)


def test_oversized_and_symlink_baseline_and_signature_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monitored = tmp_path / "watched"
    monitored.mkdir()
    (monitored / "app.cfg").write_text("setting=1\n", encoding="utf-8")

    scan_res = DirectoryScanner().scan(monitored)
    baseline = tmp_path / "baseline.json"
    sig_file = signature_path_for(baseline)
    manager = BaselineManager()
    manager.create_baseline(scan_res, baseline, secret=STRONG_SECRET)

    # Oversized .sig file must fail before JSON parsing
    sig_file.write_bytes(b"{}" + b" " * (MAX_SIGNATURE_FILE_BYTES + 32))
    res_sig = verify_baseline_signature(baseline, secret=STRONG_SECRET)
    assert not res_sig.valid
    assert res_sig.status == SignatureVerificationStatus.MALFORMED_SIGNATURE

    # Restore valid signature, then test symlink refusal on baseline
    valid_sig_hex = compute_hmac_sha256(baseline.read_bytes(), STRONG_SECRET)
    sig_file.write_bytes(serialize_signature_document(valid_sig_hex, baseline.name))

    real_lstat = os.lstat

    def _symlink_baseline_lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if Path(path) == baseline:
            return _make_fake_lstat(stat.S_IFLNK | 0o777, 128)
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", _symlink_baseline_lstat)
    res_symlink = verify_baseline_signature(baseline, secret=STRONG_SECRET)
    assert not res_symlink.valid
    assert res_symlink.status == SignatureVerificationStatus.INVALID_SIGNATURE


def test_history_backup_traversal_and_oversized_baseline_payload_rejected() -> None:
    with pytest.raises(BaselineValidationError, match="exceeds maximum"):
        validate_and_parse_baseline(b"x" * ((100 * 1024 * 1024) + 1))

    tampered_doc = {
        "schema_version": "1.0",
        "baseline_version": 2,
        "algorithm": "sha256",
        "created_at": "2026-11-29T00:00:00+00:00",
        "updated_at": "2026-11-29T00:00:00+00:00",
        "monitored_roots": ["/safe/root"],
        "entries": [],
        "history": [
            {
                "baseline_version": 2,
                "operation": "updated",
                "timestamp": "2026-11-29T00:00:00+00:00",
                "entry_count": 0,
                "previous_baseline_backup": "../../outside/evil.json",
            }
        ],
    }
    with pytest.raises(BaselineValidationError, match="traversal-free"):
        validate_and_parse_baseline(json.dumps(tampered_doc).encode("utf-8"))


def test_hmac_secret_never_leaks_into_logs_db_or_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_str = "super-sensitive-canary-hmac-secret-987654321!"
    monkeypatch.setenv("SENTINEL_FIM_HMAC_SECRET", secret_str)

    res = resolve_hmac_secret()
    assert secret_str not in repr(res)
    assert "***REDACTED***" in repr(res)

    watched = tmp_path / "watched"
    watched.mkdir()
    target = watched / "config.ini"
    target.write_text("v1\n", encoding="utf-8")

    baseline = tmp_path / "data" / "baseline.json"
    db_path = tmp_path / "data" / "sentinel.db"
    log_path = tmp_path / "logs" / "sentinel.log"
    json_out = tmp_path / "reports" / "out.json"
    csv_out = tmp_path / "reports" / "out.csv"
    md_out = tmp_path / "reports" / "out.md"

    assert (
        cli_main(
            [
                "--log-file",
                str(log_path),
                "baseline",
                "create",
                "--path",
                str(watched),
                "-b",
                str(baseline),
                "--audit-db",
                str(db_path),
            ]
        )
        == 0
    )

    target.write_text("v2-modified\n", encoding="utf-8")
    assert (
        cli_main(
            [
                "--log-file",
                str(log_path),
                "scan",
                "-b",
                str(baseline),
                "--audit-db",
                str(db_path),
            ]
        )
        == 2
    )

    for fmt, out in (("json", json_out), ("csv", csv_out), ("markdown", md_out)):
        assert (
            cli_main(
                [
                    "report",
                    "export",
                    "--db",
                    str(db_path),
                    "--format",
                    fmt,
                    "-o",
                    str(out),
                ]
            )
            == 0
        )

    close_logger_handlers(get_logger())

    assert secret_str not in log_path.read_text(encoding="utf-8")
    assert secret_str not in json_out.read_text(encoding="utf-8")
    assert secret_str not in csv_out.read_text(encoding="utf-8")
    assert secret_str not in md_out.read_text(encoding="utf-8")
    assert secret_str.encode("utf-8") not in db_path.read_bytes()


def test_config_validation_rejects_oversized_symlink_and_invalid_types(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "config.json"

    # Oversized config > 1 MiB
    cfg.write_text("{" + '"x": "' + ("a" * MAX_CONFIG_BYTES) + '"}', encoding="utf-8")
    with pytest.raises(ValueError, match="exceeds maximum"):
        load_runtime_settings(cfg)
    with pytest.raises(ValueError, match="exceeds maximum"):
        load_scanner_settings_from_config(cfg)

    # Boolean string coercion trap: "follow_symlinks": "false" must NOT coerce to True
    cfg.write_text(
        json.dumps(
            {
                "monitoring": {
                    "paths": [str(tmp_path)],
                    "follow_symlinks": "false",
                }
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="boolean"):
        load_runtime_settings(cfg)
    with pytest.raises(ValueError, match="boolean"):
        load_scanner_settings_from_config(cfg)

    # Non-string path entry, invalid interval, invalid severity, invalid env var
    bad_configs = [
        {"monitoring": {"paths": [123]}},
        {"monitoring": {"paths": [str(tmp_path)], "periodic_scan_interval_seconds": float("nan")}},
        {"monitoring": {"paths": [str(tmp_path)], "periodic_scan_interval_seconds": True}},
        {"monitoring": {"paths": [str(tmp_path)]}, "alerts": {"minimum_severity": "INVALID"}},
        {
            "monitoring": {"paths": [str(tmp_path)]},
            "baseline": {"hmac_secret_env_var": "BAD=NAME"},
        },
        {"monitoring": {"paths": [str(tmp_path)]}, "logging": {"max_bytes": -5}},
    ]
    for payload in bad_configs:
        cfg.write_text(json.dumps(payload, allow_nan=True), encoding="utf-8")
        with pytest.raises(ValueError):
            load_runtime_settings(cfg)

    # Symlink config rejected
    cfg.write_text(json.dumps({"monitoring": {"paths": [str(tmp_path)]}}), encoding="utf-8")
    monkeypatch.setattr(Path, "is_symlink", lambda self: self == cfg)
    with pytest.raises(ValueError, match="symbolic link"):
        load_runtime_settings(cfg)


def test_resource_bounds_enforced_across_hasher_monitoring_and_cli(tmp_path: Path) -> None:
    sample = tmp_path / "sample.txt"
    sample.write_text("hello", encoding="utf-8")

    with pytest.raises(ValueError, match="chunk_size"):
        hash_file(sample, chunk_size=MAX_CHUNK_SIZE + 1)

    with pytest.raises(ValueError, match="chunk_size"):
        DirectoryScanner(chunk_size=MAX_CHUNK_SIZE + 1)

    base_cfg = {
        "monitored_paths": [tmp_path],
        "baseline_file": tmp_path / "baseline.json",
        "database_path": tmp_path / "fim.db",
    }
    with pytest.raises(ValueError, match="max_queue_size"):
        MonitoringController(MonitoringConfig(**base_cfg, max_queue_size=MAX_QUEUE_SIZE_LIMIT + 1))

    with pytest.raises(ValueError, match="debounce_seconds"):
        MonitoringController(MonitoringConfig(**base_cfg, debounce_seconds=MAX_DEBOUNCE_SECONDS + 1))

    with pytest.raises(ValueError, match="scan_interval_seconds"):
        MonitoringController(MonitoringConfig(**base_cfg, scan_interval_seconds=float("inf")))

    with pytest.raises(ValueError, match="--limit"):
        ReportFilter.from_inputs(limit=MAX_REPORT_LIMIT + 1)

    assert cli_main(["monitor", "--max-queue-size", str(MAX_QUEUE_SIZE_LIMIT + 1)]) == 1
    assert cli_main(["monitor", "--interval", "nan"]) == 1
    assert cli_main(["hash", "--chunk-size", str(MAX_CHUNK_SIZE + 1), str(sample)]) == 1


def test_corrupted_sqlite_and_incompatible_schema_fail_cleanly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    corrupt_db = tmp_path / "corrupt.db"
    corrupt_db.write_bytes(b"NOT A VALID SQLITE FILE AT ALL 1234567890")

    event_store = DetectionEventStore(corrupt_db)
    ok, reason = event_store.verify_integrity()
    assert not ok
    assert "corrupt" in reason.lower() or "not a database" in reason.lower() or "integrity" in reason.lower()

    with pytest.raises(DatabaseIntegrityError):
        event_store.initialize()

    assert cli_main(["report", "summary", "--db", str(corrupt_db), "--json"]) == 1
    captured = capsys.readouterr()
    parsed = json.loads(captured.out)
    assert parsed["success"] is False

    # Future unsupported schema version must NOT be silently overwritten
    future_db = tmp_path / "future.db"
    DetectionEventStore(future_db).initialize()
    with sqlite3.connect(future_db) as conn:
        conn.execute(
            "UPDATE schema_metadata SET value = '999' WHERE key = 'storage_schema_version'"
        )
        conn.commit()

    future_store = DetectionEventStore(future_db)
    ok_future, reason_future = future_store.verify_integrity()
    assert not ok_future
    assert "999" in reason_future
    with pytest.raises(DatabaseIntegrityError):
        future_store.query_runs()

    with sqlite3.connect(future_db) as conn:
        ver_row = conn.execute(
            "SELECT value FROM schema_metadata WHERE key = 'storage_schema_version'"
        ).fetchone()
        assert ver_row[0] == "999"

    # Symlinked DB rejected
    monkeypatch.setattr(Path, "is_symlink", lambda self: self == future_db)
    with pytest.raises(DatabaseIntegrityError, match="symbolic link"):
        DetectionEventStore(future_db).query_events()


def test_sqlite_queries_resist_sql_injection_and_stay_read_only(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    watched.mkdir()
    f1 = watched / "file.txt"
    f1.write_text("one", encoding="utf-8")

    baseline = tmp_path / "baseline.json"
    sig_file = signature_path_for(baseline)
    db_path = tmp_path / "fim.db"

    mgr = BaselineManager(audit_store=BaselineAuditStore(db_path))
    mgr.create_baseline(DirectoryScanner().scan(watched), baseline, secret=STRONG_SECRET)
    f1.write_text("two", encoding="utf-8")
    loaded = mgr.verify_and_load(baseline, secret=STRONG_SECRET)
    assert loaded.document is not None

    report = ChangeDetectionEngine().detect(
        loaded,
        DirectoryScanner().scan(watched),
    )
    store = DetectionEventStore(db_path)
    store.record_report(report)

    # Attempt SQL injection payloads in parameterized query parameters
    rows = store.query_events(
        run_id="' OR 1=1 --",
        event_types=("MODIFIED'); DROP TABLE detection_events; --",),
    )
    assert rows == []
    assert len(store.query_events(limit=MAX_QUERY_LIMIT)) == 1

    # Snapshot baseline & signature digests before report operations
    baseline_sha = hashlib.sha256(baseline.read_bytes()).hexdigest()
    sig_sha = hashlib.sha256(sig_file.read_bytes()).hexdigest()

    assert cli_main(["report", "summary", "--db", str(db_path)]) == 0
    assert cli_main(["report", "alerts", "--db", str(db_path)]) == 0

    assert hashlib.sha256(baseline.read_bytes()).hexdigest() == baseline_sha
    assert hashlib.sha256(sig_file.read_bytes()).hexdigest() == sig_sha


def test_concurrent_sqlite_writes_safe(tmp_path: Path) -> None:
    db_path = tmp_path / "concurrent.db"
    audit_store = BaselineAuditStore(db_path)
    audit_store.initialize()
    errors: list[Exception] = []

    def _worker(worker_id: int) -> None:
        try:
            for idx in range(10):
                audit_store.record_event(
                    event_type=BaselineAuditEventType.BASELINE_VERIFIED,
                    baseline_path=tmp_path / f"b_{worker_id}.json",
                    status="verified",
                    details=f"worker={worker_id} iter={idx}",
                    baseline_version=1,
                )
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10.0)

    assert errors == []
    events = audit_store.list_events(limit=100)
    assert len(events) == 40
    ok, _ = audit_store.verify_integrity(full=True)
    assert ok


def test_log_injection_neutralized_and_symlink_log_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log_file = tmp_path / "app.log"
    logger = configure_logging(level="INFO", log_file=log_file, console=False)
    try:
        logger.warning(
            "Untrusted path: %s",
            "evil.txt\n2026-11-29 00:00:00 | CRITICAL | forged | fake_entry\x1b[31mRED\x1b[0m",
        )
    finally:
        close_logger_handlers(logger)

    lines = log_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    assert "\\n2026-11-29 00:00:00 | CRITICAL | forged | fake_entry" in lines[0]
    assert "\x1b" not in lines[0]

    symlink_log = tmp_path / "sym.log"
    monkeypatch.setattr(Path, "is_symlink", lambda self: self == symlink_log)
    with pytest.raises(ValueError, match="symbolic link"):
        configure_logging(level="INFO", log_file=symlink_log, console=False)


def test_csv_and_markdown_injection_neutralized_without_corrupting_paths(tmp_path: Path) -> None:
    service = ReportService(AlertEngine())
    # Construct minimal report via SQLite for realistic flow
    db_path = tmp_path / "inject.db"
    event_store = DetectionEventStore(db_path)
    event_store.initialize()
    audit_store = BaselineAuditStore(db_path)
    report = service.build_report(event_store=event_store, audit_store=audit_store)

    poisoned_path = '=cmd|\'/C calc\'!A0 + weird `backtick` \n## Forged Heading\n\x1b[31mANSI\x1b[0m_安全_🔒.txt'
    safe_path = 'weird, "quoted" file_安全_🔒.txt'
    report.alerts = [
        SecurityAlert(
            alert_id="alert-csv-inject",
            event_id="ev-1",
            run_id="run-1",
            session_id=None,
            event_type="MODIFIED",
            severity=AlertSeverity.HIGH,
            primary_path=poisoned_path,
            affected_paths=[poisoned_path, safe_path],
            detection_timestamp="2026-11-29T00:00:00+00:00",
            first_seen="2026-11-29T00:00:00+00:00",
            last_seen="2026-11-29T00:00:00+00:00",
            occurrence_count=1,
            previous_hash="a" * 64,
            current_hash="b" * 64,
            previous_size=10,
            current_size=20,
            explanation="+FORMULA_EXPLANATION\r\n<script>alert(1)</script><img src=x onerror=alert(1)>",
            recommended_actions=["@Inspect file"],
            correlated_event_ids=["ev-1"],
            source_kind="detection_event",
        ),
        SecurityAlert(
            alert_id="alert-safe-unicode",
            event_id="ev-2",
            run_id="run-1",
            session_id=None,
            event_type="CREATED",
            severity=AlertSeverity.LOW,
            primary_path=safe_path,
            affected_paths=[safe_path],
            detection_timestamp="2026-11-29T00:00:00+00:00",
            first_seen="2026-11-29T00:00:00+00:00",
            last_seen="2026-11-29T00:00:00+00:00",
            occurrence_count=1,
            previous_hash=None,
            current_hash="c" * 64,
            previous_size=None,
            current_size=12,
            explanation="Detected newly created file.",
            recommended_actions=["Review expected creation."],
            correlated_event_ids=["ev-2"],
            source_kind="detection_event",
        ),
    ]

    csv_text = render_csv(report)
    csv_rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert len(csv_rows) == 2
    assert csv_rows[0]["primary_path"].startswith("'=")
    assert csv_rows[0]["explanation"].startswith("'+")
    assert csv_rows[0]["recommended_actions"].startswith("'@")
    assert csv_rows[1]["primary_path"] == safe_path

    md_text = render_markdown(report)
    assert not any(line.lstrip().startswith("## Forged Heading") for line in md_text.splitlines())
    assert "\n## Forged Heading" not in md_text
    assert any(line.startswith("### [HIGH] MODIFIED — ``") and line.endswith("``") for line in md_text.splitlines())
    assert "<script>" not in md_text
    assert "<img " not in md_text
    assert "&lt;script&gt;" in md_text
    assert "&lt;img " in md_text
    assert "\x1b" not in md_text
    assert f"`{safe_path}`" in md_text


def test_report_export_refuses_protected_assets_and_symlinks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    watched = tmp_path / "watched"
    watched.mkdir()
    (watched / "file.txt").write_text("data", encoding="utf-8")

    baseline = tmp_path / "data" / "baseline.json"
    sig_file = signature_path_for(baseline)
    key_file = tmp_path / "secrets" / "hmac.key"
    db_path = tmp_path / "data" / "sentinel_fim.db"
    cfg_path = tmp_path / "config.json"

    cfg_path.write_text(
        json.dumps(
            {
                "monitoring": {"paths": [str(watched)]},
                "baseline": {
                    "file_path": str(baseline),
                    "hmac_secret_file": str(key_file),
                },
                "storage": {"database_path": str(db_path)},
                "reporting": {"output_directory": str(tmp_path / "reports")},
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.delenv("SENTINEL_FIM_HMAC_SECRET", raising=False)
    assert (
        cli_main(
            [
                "-c",
                str(cfg_path),
                "baseline",
                "create",
                "--init-key",
            ]
        )
        == 0
    )
    assert cli_main(["-c", str(cfg_path), "scan"]) == 0

    baseline_before = baseline.read_bytes()
    sig_before = sig_file.read_bytes()
    key_before = key_file.read_bytes()
    db_before = db_path.read_bytes()

    for protected in (baseline, sig_file, key_file, db_path):
        rc = cli_main(
            [
                "-c",
                str(cfg_path),
                "report",
                "export",
                "--format",
                "json",
                "--overwrite",
                "-o",
                str(protected),
            ]
        )
        assert rc == 1
        # Even without --config, --db alone must protect DB-linked baseline, .sig, .key, and DB
        rc_no_cfg = cli_main(
            [
                "report",
                "export",
                "--db",
                str(db_path),
                "--format",
                "json",
                "--overwrite",
                "-o",
                str(protected),
            ]
        )
        assert rc_no_cfg == 1

    assert baseline.read_bytes() == baseline_before
    assert sig_file.read_bytes() == sig_before
    assert key_file.read_bytes() == key_before
    assert db_path.read_bytes() == db_before

    # Symlink export target rejected directly
    symlink_report = tmp_path / "reports" / "symlink.json"
    report = ReportService(AlertEngine()).build_report(
        event_store=DetectionEventStore(db_path),
        audit_store=BaselineAuditStore(db_path),
    )
    monkeypatch.setattr(Path, "is_symlink", lambda self: self == symlink_report)
    with pytest.raises(ValueError, match="symbolic link"):
        export_report_file(report, symlink_report, fmt=ReportFormat.JSON, overwrite=True)


def test_example_config_and_logging_file_path_validated(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    example_settings = load_runtime_settings(repo_root / "config" / "config.example.json")
    assert example_settings.follow_symlinks is False
    assert example_settings.alerts_minimum_severity == "LOW"

    bad_cfg = tmp_path / "bad_log_path.json"
    bad_cfg.write_text(
        json.dumps(
            {
                "monitoring": {"paths": [str(tmp_path)]},
                "logging": {"file_path": 12345},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="logging.file_path"):
        load_runtime_settings(bad_cfg)


def test_ntfs_junction_python311_reparse_tag_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sentinel_fim.core.scanner as scanner_mod

    target = tmp_path / "junction_dir"
    target.mkdir()

    class _FakeStat:
        st_reparse_tag = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)

    monkeypatch.delattr(Path, "is_junction", raising=False)
    monkeypatch.setattr(scanner_mod.os, "name", "nt")
    monkeypatch.setattr(scanner_mod.os, "lstat", lambda _p: _FakeStat())
    assert scanner_mod.is_junction_path(target) is True

