"""Comprehensive tests for Sentinel FIM Change Detection Engine (Phase 4)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from sentinel_fim.baseline.manager import (
    BaselineManager,
    BaselineVerificationError,
    BaselineVerificationResult,
    BaselineVerificationStatus,
)
from sentinel_fim.cli import main
from sentinel_fim.core.scanner import DirectoryScanner, scan_paths
from sentinel_fim.crypto import hasher as hasher_mod
from sentinel_fim.detection.engine import (
    ChangeDetectionEngine,
    DetectionEventType,
    DetectionSeverity,
)
from sentinel_fim.security.baseline_integrity import (
    DEFAULT_ENV_VAR,
    generate_hmac_secret_file,
    signature_path_for,
)
from sentinel_fim.storage.events import DetectionEventStore

TEST_SECRET = b"phase4-change-detection-hmac-secret-key-256"


def _create_verified_baseline(
    watched: Path,
    baseline_path: Path,
    *,
    secret: bytes = TEST_SECRET,
) -> tuple[BaselineManager, BaselineVerificationResult]:
    manager = BaselineManager()
    initial_scan = scan_paths(watched)
    manager.create_baseline(initial_scan, baseline_path, secret=secret)
    verification = manager.verify_and_load(baseline_path, secret=secret)
    assert verification.verified is True
    return manager, verification


def test_detects_unchanged_modified_deleted_created_and_multiple_changes(
    tmp_path: Path,
) -> None:
    """Verify UNCHANGED, MODIFIED, DELETED, CREATED, and likely rename together."""
    watched = tmp_path / "watched"
    watched.mkdir()
    (watched / "unchanged.txt").write_bytes(b"same content")
    (watched / "modify_me.txt").write_bytes(b"before modification")
    (watched / "delete_me.txt").write_bytes(b"going away forever")
    (watched / "rename_me.txt").write_bytes(b"unique movable content 12345")

    baseline_path = tmp_path / "data" / "baseline.json"
    _, verification = _create_verified_baseline(watched, baseline_path)

    # Apply multiple simultaneous filesystem changes
    (watched / "modify_me.txt").write_bytes(b"after modification!")
    (watched / "delete_me.txt").unlink()
    (watched / "rename_me.txt").rename(watched / "renamed_target.txt")
    (watched / "brand_new.py").write_bytes(b"print('new')\n")

    current_scan = scan_paths(watched)
    engine = ChangeDetectionEngine()
    report = engine.detect(verification, current_scan)

    by_type: dict[DetectionEventType, list[Any]] = {}
    for ev in report.events:
        by_type.setdefault(ev.event_type, []).append(ev)

    assert [e.file_path for e in by_type[DetectionEventType.UNCHANGED]] == ["unchanged.txt"]
    assert [e.file_path for e in by_type[DetectionEventType.MODIFIED]] == ["modify_me.txt"]
    assert [e.file_path for e in by_type[DetectionEventType.DELETED]] == ["delete_me.txt"]
    assert [e.file_path for e in by_type[DetectionEventType.CREATED]] == ["brand_new.py"]
    assert len(by_type[DetectionEventType.LIKELY_RENAMED]) == 1

    rename_ev = by_type[DetectionEventType.LIKELY_RENAMED][0]
    assert rename_ev.previous_path == "rename_me.txt"
    assert rename_ev.file_path == "renamed_target.txt"
    assert rename_ev.previous_hash == rename_ev.current_hash
    assert rename_ev.severity == DetectionSeverity.LOW

    mod_ev = by_type[DetectionEventType.MODIFIED][0]
    assert mod_ev.previous_hash != mod_ev.current_hash
    assert mod_ev.previous_size == len(b"before modification")
    assert mod_ev.current_size == len(b"after modification!")
    assert mod_ev.severity == DetectionSeverity.MEDIUM

    # Verify statistics invariants
    st = report.statistics
    assert st.total_baseline_entries == 4
    assert st.total_scanned_files == 4
    assert st.unchanged_files == 1
    assert st.modified_files == 1
    assert st.deleted_files == 1
    assert st.created_files == 1
    assert st.likely_renamed_files == 1
    assert st.ambiguous_rename_candidates == 0
    assert st.inconclusive_files == 0
    assert st.scan_errors == 0
    assert (
        st.total_baseline_entries
        == st.unchanged_files
        + st.modified_files
        + st.deleted_files
        + st.likely_renamed_files
        + st.inconclusive_baseline_entries
    )
    assert (
        st.total_scanned_files
        == st.unchanged_files
        + st.modified_files
        + st.created_files
        + st.likely_renamed_files
    )


def test_duplicate_contents_and_ambiguous_rename_candidates(tmp_path: Path) -> None:
    """Verify duplicate contents are never reported as certain renames."""
    watched = tmp_path / "watched"
    watched.mkdir()
    dup_payload = b"identical duplicate content across files"
    (watched / "dup_a.txt").write_bytes(dup_payload)
    (watched / "dup_b.txt").write_bytes(dup_payload)
    (watched / "empty_a.txt").write_bytes(b"")

    baseline_path = tmp_path / "baseline.json"
    _, verification = _create_verified_baseline(watched, baseline_path)

    # Case 1: One duplicate stays unchanged, another is deleted, and a new file shares hash.
    # Also delete 0-byte empty_a and create 0-byte empty_b (empty files must NOT pair as rename).
    (watched / "dup_b.txt").unlink()
    (watched / "dup_c.txt").write_bytes(dup_payload)
    (watched / "empty_a.txt").unlink()
    (watched / "empty_b.txt").write_bytes(b"")

    report = ChangeDetectionEngine().detect(verification, scan_paths(watched))
    types = [ev.event_type for ev in report.events]

    assert DetectionEventType.LIKELY_RENAMED not in types
    assert types.count(DetectionEventType.RENAME_CANDIDATE) == 1
    assert report.statistics.likely_renamed_files == 0
    assert report.statistics.ambiguous_rename_candidates == 1
    assert report.statistics.deleted_files == 2  # dup_b.txt and empty_a.txt
    assert report.statistics.created_files == 2  # dup_c.txt and empty_b.txt

    candidate_ev = next(
        ev for ev in report.events if ev.event_type == DetectionEventType.RENAME_CANDIDATE
    )
    assert candidate_ev.verification_status == "ambiguous_duplicate_sha256_match"
    assert candidate_ev.details["hash_present_in_unchanged_or_modified"] is True


def test_multiple_deleted_and_created_duplicates_are_ambiguous(tmp_path: Path) -> None:
    """Verify 2 deleted + 2 created files with same SHA-256 produce ambiguous candidates."""
    watched = tmp_path / "watched"
    watched.mkdir()
    payload = b"shared-payload-bytes"
    (watched / "one.txt").write_bytes(payload)
    (watched / "two.txt").write_bytes(payload)

    baseline_path = tmp_path / "baseline.json"
    _, verification = _create_verified_baseline(watched, baseline_path)

    (watched / "one.txt").unlink()
    (watched / "two.txt").unlink()
    (watched / "three.txt").write_bytes(payload)
    (watched / "four.txt").write_bytes(payload)

    report = ChangeDetectionEngine().detect(verification, scan_paths(watched))
    st = report.statistics
    assert st.likely_renamed_files == 0
    assert st.ambiguous_rename_candidates == 1
    assert st.deleted_files == 2
    assert st.created_files == 2


def test_inaccessible_files_and_dirs_marked_inconclusive_not_deleted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify permission errors on files or subdirs yield INCONCLUSIVE, never false DELETED."""
    watched = tmp_path / "watched"
    sub = watched / "restricted"
    sub.mkdir(parents=True)
    locked_file = watched / "locked.txt"
    locked_file.write_bytes(b"locked-contents")
    sub_file = sub / "nested.txt"
    sub_file.write_bytes(b"nested-contents")
    (watched / "healthy.txt").write_bytes(b"healthy")

    baseline_path = tmp_path / "baseline.json"
    _, verification = _create_verified_baseline(watched, baseline_path)

    real_open = open
    real_scandir = os.scandir

    def _deny_locked_open(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        if Path(file) == locked_file.resolve() and "b" in mode:
            raise PermissionError("Access denied on locked file")
        return real_open(file, mode, *args, **kwargs)

    def _deny_sub_scandir(path: Any) -> Any:
        if Path(path) == sub.resolve():
            raise PermissionError("Access denied listing restricted directory")
        return real_scandir(path)

    monkeypatch.setattr("builtins.open", _deny_locked_open)
    monkeypatch.setattr("os.scandir", _deny_sub_scandir)

    # Also add an unreadable brand-new file by failing open on it
    new_locked = watched / "new_unreadable.txt"
    new_locked.write_bytes(b"unreadable")

    def _deny_both_open(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        if Path(file) in {locked_file.resolve(), new_locked.resolve()} and "b" in mode:
            raise PermissionError("Access denied")
        return real_open(file, mode, *args, **kwargs)

    monkeypatch.setattr("builtins.open", _deny_both_open)

    scan_res = scan_paths(watched)
    report = ChangeDetectionEngine().detect(verification, scan_res)

    assert report.statistics.deleted_files == 0
    assert report.statistics.unchanged_files == 1
    assert report.statistics.inconclusive_baseline_entries == 2  # locked.txt + restricted/nested.txt
    assert report.statistics.inconclusive_files == 3  # 2 baseline entries + 1 new unreadable file
    assert report.statistics.scan_errors == 3


def test_incomplete_scan_missing_root_and_partial_scan_prevent_false_deletions(
    tmp_path: Path,
) -> None:
    """Verify missing or unscanned baseline roots classify entries as INCONCLUSIVE."""
    dir_a = tmp_path / "dir_a"
    dir_b = tmp_path / "dir_b"
    dir_a.mkdir()
    dir_b.mkdir()
    (dir_a / "a.txt").write_bytes(b"aaa")
    (dir_b / "b.txt").write_bytes(b"bbb")

    baseline_path = tmp_path / "baseline.json"
    _, verification = _create_verified_baseline([dir_a, dir_b], baseline_path)

    # Partial scan covering only dir_a: dir_b/b.txt must be INCONCLUSIVE, not DELETED
    partial_scan = scan_paths(dir_a)
    partial_report = ChangeDetectionEngine().detect(verification, partial_scan)
    assert partial_report.statistics.unchanged_files == 1
    assert partial_report.statistics.deleted_files == 0
    assert partial_report.statistics.inconclusive_baseline_entries == 1

    # Missing root scan: dir_a deleted/unmounted -> INCONCLUSIVE, not DELETED
    (dir_a / "a.txt").unlink()
    dir_a.rmdir()
    missing_scan = scan_paths([dir_a, dir_b])
    missing_report = ChangeDetectionEngine().detect(verification, missing_scan)
    assert missing_report.statistics.deleted_files == 0
    assert missing_report.statistics.unchanged_files == 1
    assert missing_report.statistics.inconclusive_baseline_entries == 1


def test_concurrent_filesystem_change_during_scan_yields_inconclusive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify concurrent modification mid-hash during scan yields INCONCLUSIVE."""
    watched = tmp_path / "watched"
    watched.mkdir()
    target = watched / "busy.bin"
    target.write_bytes(b"X" * 1024)

    baseline_path = tmp_path / "baseline.json"
    _, verification = _create_verified_baseline(watched, baseline_path)

    real_open = open
    mutated = False

    class _MutatingReader:
        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def read(self, size: int = -1) -> bytes:
            nonlocal mutated
            data = self._inner.read(size)
            if data and not mutated:
                mutated = True
                with real_open(target, "ab") as writer:
                    writer.write(b"CONCURRENT_CHANGE")
            return data

        def fileno(self) -> int:
            return self._inner.fileno()

        def __enter__(self) -> _MutatingReader:
            return self

        def __exit__(self, *args: object) -> None:
            self._inner.__exit__(*args)

    def _wrapped_open(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        handle = real_open(file, mode, *args, **kwargs)
        if Path(file) == target.resolve() and mode == "rb":
            return _MutatingReader(handle)
        return handle

    monkeypatch.setattr("builtins.open", _wrapped_open)
    monkeypatch.setattr(hasher_mod, "DEFAULT_CHUNK_SIZE", 256)

    scan_res = DirectoryScanner(chunk_size=256).scan(watched)
    report = ChangeDetectionEngine().detect(verification, scan_res)

    assert report.statistics.deleted_files == 0
    assert report.statistics.inconclusive_files == 1
    assert report.events[0].event_type == DetectionEventType.INCONCLUSIVE
    assert "changed_during_hash" in report.events[0].verification_status


def test_rejects_unverified_or_tampered_baselines(tmp_path: Path) -> None:
    """Verify engine refuses unverified, missing, or tampered baselines."""
    watched = tmp_path / "watched"
    watched.mkdir()
    (watched / "doc.txt").write_bytes(b"doc")

    baseline_path = tmp_path / "baseline.json"
    manager, _ = _create_verified_baseline(watched, baseline_path)
    scan_res = scan_paths(watched)
    engine = ChangeDetectionEngine()

    # Reject synthetic unverified BaselineVerificationResult
    unverified = BaselineVerificationResult(
        verified=False,
        status=BaselineVerificationStatus.INVALID_SIGNATURE,
        message="Tampered",
        baseline_path=str(baseline_path),
        signature_path=str(signature_path_for(baseline_path)),
        document=None,
    )
    with pytest.raises(BaselineVerificationError):
        engine.detect(unverified, scan_res)

    # Reject tampered baseline file on disk
    tampered = baseline_path.read_text(encoding="utf-8").replace("doc.txt", "hacked.txt")
    baseline_path.write_text(tampered, encoding="utf-8")
    with pytest.raises(BaselineVerificationError):
        engine.detect_from_baseline_file(
            baseline_path,
            scan_res,
            baseline_manager=manager,
            secret=TEST_SECRET,
        )

    # Reject missing baseline
    with pytest.raises(BaselineVerificationError):
        engine.detect_from_baseline_file(
            tmp_path / "missing_baseline.json",
            scan_res,
            baseline_manager=manager,
            secret=TEST_SECRET,
        )


def test_empty_baseline_and_empty_current_directory(tmp_path: Path) -> None:
    """Verify empty baseline -> CREATED and populated baseline vs empty dir -> DELETED."""
    watched = tmp_path / "watched"
    watched.mkdir()

    empty_baseline_path = tmp_path / "empty_bl.json"
    _, empty_ver = _create_verified_baseline(watched, empty_baseline_path)

    # Empty baseline vs newly added file -> CREATED
    (watched / "first.txt").write_bytes(b"first")
    report_created = ChangeDetectionEngine().detect(empty_ver, scan_paths(watched))
    assert report_created.statistics.total_baseline_entries == 0
    assert report_created.statistics.created_files == 1
    assert report_created.events[0].event_type == DetectionEventType.CREATED

    # Populated baseline vs emptied directory -> DELETED
    pop_baseline_path = tmp_path / "pop_bl.json"
    _, pop_ver = _create_verified_baseline(watched, pop_baseline_path)
    (watched / "first.txt").unlink()

    report_deleted = ChangeDetectionEngine().detect(pop_ver, scan_paths(watched))
    assert report_deleted.statistics.total_baseline_entries == 1
    assert report_deleted.statistics.total_scanned_files == 0
    assert report_deleted.statistics.deleted_files == 1
    assert report_deleted.events[0].event_type == DetectionEventType.DELETED


def test_boundary_violation_surfaces_as_inconclusive_event(tmp_path: Path) -> None:
    """Verify path boundary violations during scan appear as INCONCLUSIVE events."""
    allowed = tmp_path / "allowed"
    outside = tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()
    (allowed / "safe.txt").write_bytes(b"safe")
    (outside / "secret.txt").write_bytes(b"secret")

    baseline_path = tmp_path / "baseline.json"
    _, verification = _create_verified_baseline(allowed, baseline_path)

    scanner = DirectoryScanner(allowed_boundaries=[allowed])
    scan_res = scanner.scan([allowed, outside])
    report = ChangeDetectionEngine().detect(verification, scan_res)

    assert report.statistics.unchanged_files == 1
    assert report.statistics.scan_errors == 1
    assert report.statistics.inconclusive_files == 1
    inc = next(e for e in report.events if e.event_type == DetectionEventType.INCONCLUSIVE)
    assert inc.verification_status == "inconclusive_outside_boundary"


def test_detection_event_sqlite_storage_and_baseline_immutability(tmp_path: Path) -> None:
    """Verify SQLite stores detection runs and events without touching baselines."""
    watched = tmp_path / "watched"
    watched.mkdir()
    (watched / "keep.txt").write_bytes(b"keep")
    (watched / "edit.txt").write_bytes(b"v1")

    baseline_path = tmp_path / "data" / "baseline.json"
    _, verification = _create_verified_baseline(watched, baseline_path)
    baseline_bytes_before = baseline_path.read_bytes()
    sig_bytes_before = signature_path_for(baseline_path).read_bytes()

    (watched / "edit.txt").write_bytes(b"v2")
    (watched / "added.txt").write_bytes(b"added")

    report = ChangeDetectionEngine().detect(verification, scan_paths(watched))
    store = DetectionEventStore(tmp_path / "data" / "sentinel.db")
    stored_count = store.record_report(report, include_unchanged=False)

    assert stored_count == 2  # MODIFIED + CREATED (UNCHANGED omitted by default)
    runs = store.list_runs()
    assert len(runs) == 1
    assert runs[0].run_id == report.run_id
    assert runs[0].unchanged_files == 1
    assert runs[0].modified_files == 1
    assert runs[0].created_files == 1

    stored_events = store.list_events(run_id=report.run_id)
    assert {e.event_type for e in stored_events} == {"modified", "created"}
    assert baseline_path.read_bytes() == baseline_bytes_before
    assert signature_path_for(baseline_path).read_bytes() == sig_bytes_before


def test_cli_scan_lifecycle_clean_changes_and_tampered_refusal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify CLI `scan` exit codes (0 clean, 2 findings, 1 error), --json, and --config."""
    monkeypatch.delenv(DEFAULT_ENV_VAR, raising=False)
    watched = tmp_path / "watched"
    watched.mkdir()
    file_a = watched / "a.txt"
    file_a.write_bytes(b"initial")

    baseline_file = tmp_path / "data" / "baseline.json"
    key_file = tmp_path / "secrets" / "hmac.key"
    db_file = tmp_path / "data" / "sentinel.db"
    generate_hmac_secret_file(key_file)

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
                "storage": {"database_path": str(db_file)},
            }
        ),
        encoding="utf-8",
    )

    # Create baseline first
    assert main(["baseline", "create", "--config", str(cfg_path)]) == 0
    capsys.readouterr()

    # 1. Clean scan -> exit 0
    assert main(["scan", "--config", str(cfg_path)]) == 0
    clean_out = capsys.readouterr().out
    assert "Unchanged: 1" in clean_out
    assert key_file.read_text(encoding="utf-8").strip() not in clean_out

    # 2. Modify + create -> exit 2 and valid --json output
    file_a.write_bytes(b"tampered content")
    (watched / "extra.txt").write_bytes(b"extra")
    assert main(["scan", "--path", str(watched), "--config", str(cfg_path), "--json"]) == 2
    json_out = json.loads(capsys.readouterr().out)
    assert json_out["statistics"]["modified_files"] == 1
    assert json_out["statistics"]["created_files"] == 1
    assert len(DetectionEventStore(db_file).list_runs()) == 2

    # 3. Tampered baseline -> exit 1 (refused)
    baseline_file.write_text(
        baseline_file.read_text(encoding="utf-8").replace("a.txt", "forged.txt"),
        encoding="utf-8",
    )
    assert main(["scan", "--config", str(cfg_path)]) == 1
    assert "Refused comparison" in capsys.readouterr().out
