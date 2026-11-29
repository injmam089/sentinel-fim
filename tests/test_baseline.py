"""Comprehensive tests for Sentinel FIM Baseline Management Engine (Phase 3)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from sentinel_fim.baseline.manager import (
    BASELINE_SCHEMA_VERSION,
    BaselineExistsError,
    BaselineManager,
    BaselineNotFoundError,
    BaselineValidationError,
    BaselineVerificationError,
    BaselineVerificationStatus,
    ConfirmationRequiredError,
    IncompleteScanError,
    validate_and_parse_baseline,
)
from sentinel_fim.cli import main
from sentinel_fim.core.models import FileMetadata, ScanError, ScanResult, ScanStatistics
from sentinel_fim.core.scanner import scan_paths
from sentinel_fim.security.baseline_integrity import (
    DEFAULT_ENV_VAR,
    KeyUnavailableError,
    compute_hmac_sha256,
    generate_hmac_secret_file,
    serialize_signature_document,
    signature_path_for,
)
from sentinel_fim.storage.audit import BaselineAuditEventType, BaselineAuditStore

TEST_SECRET = b"phase3-super-secure-hmac-secret-key-256-bit"


def _make_sample_tree(root: Path) -> Path:
    watched = root / "watched"
    sub = watched / "sub"
    sub.mkdir(parents=True)
    (watched / "alpha.txt").write_bytes(b"alpha content")
    (sub / "beta.py").write_bytes(b"print('beta')\n")
    return watched


def _make_signed_payload(
    baseline_path: Path,
    payload: dict[str, Any],
    secret: bytes = TEST_SECRET,
) -> None:
    raw = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
    baseline_path.write_bytes(raw)
    sig_hex = compute_hmac_sha256(raw, secret)
    signature_path_for(baseline_path).write_bytes(
        serialize_signature_document(sig_hex, baseline_path.name)
    )


def _valid_baseline_dict(root: str = "D:\\watched") -> dict[str, Any]:
    return {
        "schema_version": BASELINE_SCHEMA_VERSION,
        "baseline_version": 1,
        "algorithm": "sha256",
        "created_at": "2026-11-29T01:30:00+00:00",
        "updated_at": "2026-11-29T01:30:00+00:00",
        "monitored_roots": [root],
        "entries": [
            {
                "relative_path": "alpha.txt",
                "root_path": root,
                "sha256": "a" * 64,
                "size_bytes": 10,
                "modified_timestamp": 1795894827.0,
                "modified_iso": "2026-11-29T01:30:00+00:00",
                "file_type": "regular_file",
                "extension": ".txt",
            }
        ],
        "history": [
            {
                "baseline_version": 1,
                "operation": "created",
                "timestamp": "2026-11-29T01:30:00+00:00",
                "entry_count": 1,
                "previous_baseline_backup": None,
            }
        ],
    }


def test_baseline_creation_multi_dir_and_no_secret_in_json(tmp_path: Path) -> None:
    """Verify baseline creation across multiple roots without storing secrets in JSON."""
    dir_a = tmp_path / "dir_a"
    dir_b = tmp_path / "dir_b"
    dir_a.mkdir()
    dir_b.mkdir()
    (dir_a / "common.txt").write_bytes(b"dir a version")
    (dir_b / "common.txt").write_bytes(b"dir b version")

    scan_result = scan_paths([dir_a, dir_b])
    baseline_path = tmp_path / "data" / "baseline.json"
    audit_store = BaselineAuditStore(tmp_path / "data" / "audit.db")
    manager = BaselineManager(audit_store=audit_store)

    doc = manager.create_baseline(scan_result, baseline_path, secret=TEST_SECRET)
    assert baseline_path.is_file()
    assert signature_path_for(baseline_path).is_file()
    assert doc.schema_version == BASELINE_SCHEMA_VERSION
    assert doc.baseline_version == 1
    assert doc.algorithm == "sha256"
    assert len(doc.monitored_roots) == 2
    assert len(doc.entries) == 2
    assert [e.relative_path for e in doc.entries] == ["common.txt", "common.txt"]

    raw_text = baseline_path.read_text(encoding="utf-8")
    assert TEST_SECRET.decode("ascii") not in raw_text

    # Existing baseline cannot be silently overwritten via create
    with pytest.raises(BaselineExistsError):
        manager.create_baseline(scan_result, baseline_path, secret=TEST_SECRET)

    events = audit_store.list_events()
    assert [e.event_type for e in events] == [
        BaselineAuditEventType.BASELINE_REJECTED,
        BaselineAuditEventType.BASELINE_CREATED,
    ]


def test_baseline_load_verify_and_tamper_detection(tmp_path: Path) -> None:
    """Verify valid loading, tamper detection, missing signature, and key errors."""
    watched = _make_sample_tree(tmp_path)
    scan_result = scan_paths(watched)
    baseline_path = tmp_path / "baseline.json"
    sig_path = signature_path_for(baseline_path)
    audit_store = BaselineAuditStore(tmp_path / "audit.db")
    manager = BaselineManager(audit_store=audit_store)

    manager.create_baseline(scan_result, baseline_path, secret=TEST_SECRET)

    # Valid verify & load
    ok_res = manager.verify_and_load(baseline_path, secret=TEST_SECRET)
    assert ok_res.verified is True
    assert ok_res.status == BaselineVerificationStatus.VERIFIED
    assert ok_res.document is not None
    assert len(ok_res.document.entries) == 2

    # Wrong key
    wrong_key_res = manager.verify_and_load(
        baseline_path, secret=b"wrong-secret-key-0123456789abcdef"
    )
    assert wrong_key_res.verified is False
    assert wrong_key_res.status == BaselineVerificationStatus.INVALID_SIGNATURE
    assert wrong_key_res.document is None

    # Modified baseline file detected
    original_bytes = baseline_path.read_bytes()
    tampered_text = original_bytes.decode("utf-8").replace("alpha.txt", "evil.txt")
    baseline_path.write_text(tampered_text, encoding="utf-8")
    tamper_res = manager.verify_and_load(baseline_path, secret=TEST_SECRET)
    assert tamper_res.verified is False
    assert tamper_res.status == BaselineVerificationStatus.INVALID_SIGNATURE
    assert tamper_res.document is None

    # Restore baseline, delete signature
    baseline_path.write_bytes(original_bytes)
    sig_path.unlink()
    missing_sig_res = manager.verify_and_load(baseline_path, secret=TEST_SECRET)
    assert missing_sig_res.verified is False
    assert missing_sig_res.status == BaselineVerificationStatus.MISSING_SIGNATURE

    # Missing key
    no_key_res = manager.verify_and_load(baseline_path, secret=None)
    assert no_key_res.verified is False
    assert no_key_res.status == BaselineVerificationStatus.KEY_UNAVAILABLE

    event_types = {e.event_type for e in audit_store.list_events()}
    assert BaselineAuditEventType.BASELINE_VERIFIED in event_types
    assert BaselineAuditEventType.BASELINE_VERIFICATION_FAILED in event_types
    assert BaselineAuditEventType.KEY_UNAVAILABLE in event_types


def test_schema_validation_edge_cases(tmp_path: Path) -> None:
    """Verify malformed JSON, missing fields, unsupported version, duplicates, unsafe paths."""
    manager = BaselineManager()

    # 1. Malformed JSON (even if signed)
    bad_json_path = tmp_path / "malformed.json"
    bad_raw = b"{not valid json"
    bad_json_path.write_bytes(bad_raw)
    signature_path_for(bad_json_path).write_bytes(
        serialize_signature_document(compute_hmac_sha256(bad_raw, TEST_SECRET), bad_json_path.name)
    )
    res_malformed = manager.verify_and_load(bad_json_path, secret=TEST_SECRET)
    assert res_malformed.verified is False
    assert res_malformed.status == BaselineVerificationStatus.MALFORMED_JSON

    # 2. Missing required fields
    missing_fields = _valid_baseline_dict()
    del missing_fields["entries"]
    missing_path = tmp_path / "missing_fields.json"
    _make_signed_payload(missing_path, missing_fields)
    res_missing = manager.verify_and_load(missing_path, secret=TEST_SECRET)
    assert res_missing.verified is False
    assert res_missing.status == BaselineVerificationStatus.SCHEMA_INVALID

    # 3. Unsupported schema version
    bad_ver = _valid_baseline_dict()
    bad_ver["schema_version"] = "99.0"
    bad_ver_path = tmp_path / "bad_ver.json"
    _make_signed_payload(bad_ver_path, bad_ver)
    res_ver = manager.verify_and_load(bad_ver_path, secret=TEST_SECRET)
    assert res_ver.verified is False
    assert res_ver.status == BaselineVerificationStatus.UNSUPPORTED_VERSION

    # 4. Unsupported algorithm
    bad_alg = _valid_baseline_dict()
    bad_alg["algorithm"] = "md5"
    with pytest.raises(BaselineValidationError) as exc_alg:
        validate_and_parse_baseline(json.dumps(bad_alg).encode("utf-8"))
    assert exc_alg.value.status == BaselineVerificationStatus.UNSUPPORTED_ALGORITHM

    # 5. Duplicate paths
    dup_data = _valid_baseline_dict()
    dup_data["entries"].append(dict(dup_data["entries"][0]))
    with pytest.raises(BaselineValidationError, match="Duplicate"):
        validate_and_parse_baseline(json.dumps(dup_data).encode("utf-8"))

    # 6. Unsafe relative paths (traversal, absolute, drive letter, NUL)
    for unsafe in ("../escape.txt", "sub/../../etc/passwd", "/etc/passwd", "C:\\Windows\\win.ini", "bad\x00.txt"):
        unsafe_data = _valid_baseline_dict()
        unsafe_data["entries"][0]["relative_path"] = unsafe
        with pytest.raises(BaselineValidationError):
            validate_and_parse_baseline(json.dumps(unsafe_data).encode("utf-8"))


def test_empty_directory_and_incomplete_scan_handling(tmp_path: Path) -> None:
    """Verify empty directories succeed while incomplete scans are rejected."""
    empty_dir = tmp_path / "empty_watched"
    empty_dir.mkdir()
    empty_scan = scan_paths(empty_dir)

    baseline_path = tmp_path / "empty_baseline.json"
    audit_store = BaselineAuditStore(tmp_path / "audit.db")
    manager = BaselineManager(audit_store=audit_store)

    doc = manager.create_baseline(empty_scan, baseline_path, secret=TEST_SECRET)
    assert doc.entries == []
    assert doc.monitored_roots == [str(empty_dir.resolve())]
    assert manager.verify_and_load(baseline_path, secret=TEST_SECRET).verified is True

    # Incomplete scan (has ScanError) rejected
    incomplete_scan = scan_paths([empty_dir, tmp_path / "does_not_exist"])
    with pytest.raises(IncompleteScanError):
        manager.create_baseline(incomplete_scan, tmp_path / "bad_baseline.json", secret=TEST_SECRET)

    # Scan with incomplete/broken FileMetadata rejected
    broken_scan = ScanResult(
        files=[
            FileMetadata(
                absolute_path=str(empty_dir / "broken.txt"),
                relative_path="broken.txt",
                root_path=str(empty_dir.resolve()),
                size_bytes=10,
                modified_timestamp=100.0,
                modified_iso="2026-11-29T01:30:00+00:00",
                sha256="not-a-sha256",
                file_type="regular_file",
                extension=".txt",
            )
        ],
        errors=[],
        statistics=ScanStatistics(roots_configured=1, roots_scanned=1, files_hashed=1),
        started_at="2026-11-29T01:30:00+00:00",
        completed_at="2026-11-29T01:30:01+00:00",
        roots=[str(empty_dir.resolve())],
    )
    with pytest.raises(IncompleteScanError):
        manager.create_baseline(broken_scan, tmp_path / "broken_baseline.json", secret=TEST_SECRET)

    # Verify ScanError path rejection
    err_scan = ScanResult(
        files=[],
        errors=[ScanError(path="x", status="permission_denied", message="denied")],
        statistics=ScanStatistics(roots_configured=1, roots_scanned=1, errors_count=1),
        started_at="2026-11-29T01:30:00+00:00",
        completed_at="2026-11-29T01:30:01+00:00",
        roots=[str(empty_dir.resolve())],
    )
    with pytest.raises(IncompleteScanError):
        manager.create_baseline(err_scan, tmp_path / "err_baseline.json", secret=TEST_SECRET)


def test_atomic_write_failure_preserves_clean_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify atomic write failures leave no partial files and restore prior baselines."""
    watched = _make_sample_tree(tmp_path)
    scan_1 = scan_paths(watched)
    baseline_path = tmp_path / "baseline.json"
    sig_path = signature_path_for(baseline_path)
    manager = BaselineManager()

    # Failure during initial create leaves no baseline or leftover temp files
    real_replace = os.replace

    def _fail_create_replace(src: Any, dst: Any) -> None:
        if Path(dst) == sig_path:
            raise OSError("Simulated disk failure on signature replace")
        real_replace(src, dst)

    monkeypatch.setattr("os.replace", _fail_create_replace)
    with pytest.raises(OSError, match="Simulated disk failure"):
        manager.create_baseline(scan_1, baseline_path, secret=TEST_SECRET)

    assert not baseline_path.exists()
    assert not sig_path.exists()
    assert list(tmp_path.glob("*.tmp")) == []

    # Create valid v1 cleanly, then fail during v2 update -> v1 restored intact
    monkeypatch.undo()
    manager.create_baseline(scan_1, baseline_path, secret=TEST_SECRET)
    v1_bytes = baseline_path.read_bytes()
    v1_sig_bytes = sig_path.read_bytes()

    (watched / "gamma.txt").write_bytes(b"gamma")
    scan_2 = scan_paths(watched)

    monkeypatch.setattr("os.replace", _fail_create_replace)
    with pytest.raises(OSError, match="Simulated disk failure"):
        manager.update_baseline(scan_2, baseline_path, confirm=True, secret=TEST_SECRET)

    monkeypatch.undo()
    assert baseline_path.read_bytes() == v1_bytes
    assert sig_path.read_bytes() == v1_sig_bytes
    verified = manager.verify_and_load(baseline_path, secret=TEST_SECRET)
    assert verified.verified is True
    assert verified.document is not None
    assert verified.document.baseline_version == 1


def test_controlled_baseline_update_and_backup_preservation(tmp_path: Path) -> None:
    """Verify controlled update requires confirmation, verifies old baseline, and preserves backup."""
    watched = _make_sample_tree(tmp_path)
    baseline_path = tmp_path / "data" / "baseline.json"
    audit_store = BaselineAuditStore(tmp_path / "data" / "audit.db")
    manager = BaselineManager(audit_store=audit_store)

    # Update fails when baseline does not exist
    scan_1 = scan_paths(watched)
    with pytest.raises(BaselineNotFoundError):
        manager.update_baseline(scan_1, baseline_path, confirm=True, secret=TEST_SECRET)

    # Create v1
    v1_doc = manager.create_baseline(scan_1, baseline_path, secret=TEST_SECRET)
    assert v1_doc.baseline_version == 1

    # Update fails without confirmation
    (watched / "new_file.txt").write_bytes(b"new content")
    scan_2 = scan_paths(watched)
    with pytest.raises(ConfirmationRequiredError):
        manager.update_baseline(scan_2, baseline_path, confirm=False, secret=TEST_SECRET)

    # Update fails if existing baseline was tampered with
    original_bytes = baseline_path.read_bytes()
    baseline_path.write_bytes(original_bytes + b" ")
    with pytest.raises(BaselineVerificationError):
        manager.update_baseline(scan_2, baseline_path, confirm=True, secret=TEST_SECRET)
    baseline_path.write_bytes(original_bytes)

    # Confirmed update succeeds and preserves verified v1 backup
    v2_doc, backup_path = manager.update_baseline(
        scan_2,
        baseline_path,
        confirm=True,
        secret=TEST_SECRET,
    )
    assert v2_doc.baseline_version == 2
    assert v2_doc.created_at == v1_doc.created_at
    assert len(v2_doc.entries) == 3
    assert len(v2_doc.history) == 2
    assert v2_doc.history[-1].operation == "updated"
    assert v2_doc.history[-1].previous_baseline_backup == str(backup_path)
    assert backup_path.is_file()
    assert signature_path_for(backup_path).is_file()

    # Backup itself passes independent HMAC verification as v1
    backup_check = manager.verify_and_load(backup_path, secret=TEST_SECRET, record_audit=False)
    assert backup_check.verified is True
    assert backup_check.document is not None
    assert backup_check.document.baseline_version == 1

    # Audit log contains updated event
    events = audit_store.list_events()
    assert any(e.event_type == BaselineAuditEventType.BASELINE_UPDATED for e in events)


def test_cli_baseline_lifecycle_and_secret_redaction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify CLI `baseline create|verify|show|update` and zero secret exposure."""
    monkeypatch.delenv(DEFAULT_ENV_VAR, raising=False)
    watched = _make_sample_tree(tmp_path)
    baseline_file = tmp_path / "data" / "baseline.json"
    key_file = tmp_path / "secrets" / "hmac.key"
    audit_db = tmp_path / "data" / "audit.db"
    before_stat = (watched / "alpha.txt").stat()

    # 1. Create baseline with --init-key
    rc_create = main(
        [
            "baseline",
            "create",
            "--path",
            str(watched),
            "--baseline-file",
            str(baseline_file),
            "--key-file",
            str(key_file),
            "--audit-db",
            str(audit_db),
            "--init-key",
        ]
    )
    assert rc_create == 0
    out_create = capsys.readouterr().out
    assert "Baseline created successfully" in out_create
    key_secret_text = key_file.read_text(encoding="utf-8").strip()
    assert key_secret_text not in out_create

    # 2. Verify baseline
    rc_verify = main(
        [
            "baseline",
            "verify",
            "--baseline-file",
            str(baseline_file),
            "--key-file",
            str(key_file),
            "--audit-db",
            str(audit_db),
        ]
    )
    assert rc_verify == 0
    out_verify = capsys.readouterr().out
    assert "[VERIFIED]" in out_verify
    assert key_secret_text not in out_verify

    # 3. Show verified baseline
    rc_show = main(
        [
            "baseline",
            "show",
            "--baseline-file",
            str(baseline_file),
            "--key-file",
            str(key_file),
            "--audit-db",
            str(audit_db),
        ]
    )
    assert rc_show == 0
    out_show = capsys.readouterr().out
    assert "alpha.txt" in out_show
    assert "sub/beta.py" in out_show
    assert key_secret_text not in out_show

    # 4. Update without --confirm fails safely
    (watched / "added.txt").write_bytes(b"added")
    rc_no_confirm = main(
        [
            "baseline",
            "update",
            "--path",
            str(watched),
            "--baseline-file",
            str(baseline_file),
            "--key-file",
            str(key_file),
            "--audit-db",
            str(audit_db),
        ]
    )
    assert rc_no_confirm == 1
    assert "--confirm" in capsys.readouterr().out

    # 5. Update with --confirm succeeds
    rc_update = main(
        [
            "baseline",
            "update",
            "--path",
            str(watched),
            "--baseline-file",
            str(baseline_file),
            "--key-file",
            str(key_file),
            "--audit-db",
            str(audit_db),
            "--confirm",
        ]
    )
    assert rc_update == 0
    out_update = capsys.readouterr().out
    assert "updated to v2" in out_update
    assert key_secret_text not in out_update

    # 6. Tampering causes verify and show to refuse
    saved_bytes = baseline_file.read_bytes()
    baseline_file.write_text(
        saved_bytes.decode("utf-8").replace("added.txt", "tampered.txt"),
        encoding="utf-8",
    )
    assert (
        main(
            [
                "baseline",
                "verify",
                "--baseline-file",
                str(baseline_file),
                "--key-file",
                str(key_file),
                "--audit-db",
                str(audit_db),
            ]
        )
        == 1
    )
    assert "[FAILED]" in capsys.readouterr().out

    assert (
        main(
            [
                "baseline",
                "show",
                "--baseline-file",
                str(baseline_file),
                "--key-file",
                str(key_file),
                "--audit-db",
                str(audit_db),
            ]
        )
        == 1
    )
    show_err = capsys.readouterr().out
    assert "Refused to display unverified baseline" in show_err
    assert "tampered.txt" not in show_err

    # Monitored file untouched throughout all baseline operations
    after_stat = (watched / "alpha.txt").stat()
    assert before_stat.st_mtime_ns == after_stat.st_mtime_ns

    # Verify key-unavailable fails gracefully
    missing_key = tmp_path / "secrets" / "missing.key"
    assert (
        main(
            [
                "baseline",
                "verify",
                "--baseline-file",
                str(baseline_file),
                "--key-file",
                str(missing_key),
                "--audit-db",
                str(audit_db),
            ]
        )
        == 1
    )
    assert "key_unavailable" in capsys.readouterr().out

    # Audit DB recorded full lifecycle
    events = BaselineAuditStore(audit_db).list_events(limit=20)
    recorded_types = {e.event_type for e in events}
    assert recorded_types >= {
        BaselineAuditEventType.BASELINE_CREATED,
        BaselineAuditEventType.BASELINE_VERIFIED,
        BaselineAuditEventType.BASELINE_REJECTED,
        BaselineAuditEventType.BASELINE_UPDATED,
        BaselineAuditEventType.BASELINE_VERIFICATION_FAILED,
        BaselineAuditEventType.KEY_UNAVAILABLE,
    }


def test_cli_baseline_with_config_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify CLI `baseline` reads baseline, key, storage, and monitoring config cleanly."""
    monkeypatch.delenv(DEFAULT_ENV_VAR, raising=False)
    watched = _make_sample_tree(tmp_path)
    key_file = tmp_path / "secrets" / "cfg.key"
    generate_hmac_secret_file(key_file)
    baseline_file = tmp_path / "data" / "cfg_baseline.json"
    audit_db = tmp_path / "data" / "cfg_audit.db"

    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(
        json.dumps(
            {
                "monitoring": {
                    "paths": [str(watched)],
                    "recursive": True,
                    "follow_symlinks": False,
                    "exclusions": {"extensions": [".tmp"]},
                },
                "baseline": {
                    "file_path": str(baseline_file),
                    "hmac_secret_env_var": DEFAULT_ENV_VAR,
                    "hmac_secret_file": str(key_file),
                },
                "storage": {"database_path": str(audit_db)},
            }
        ),
        encoding="utf-8",
    )

    rc_create = main(["baseline", "create", "--config", str(cfg_path), "--json"])
    assert rc_create == 0
    created_payload = json.loads(capsys.readouterr().out)
    assert created_payload["success"] is True
    assert created_payload["entry_count"] == 2

    rc_verify = main(["baseline", "verify", "--config", str(cfg_path), "--json"])
    assert rc_verify == 0
    verified_payload = json.loads(capsys.readouterr().out)
    assert verified_payload["verified"] is True
    assert verified_payload["status"] == "verified"
