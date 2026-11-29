"""Comprehensive deterministic tests for Phase 5 real-time monitoring."""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from watchdog.events import FileCreatedEvent, FileModifiedEvent, FileMovedEvent

from sentinel_fim.baseline.manager import BaselineManager, BaselineVerificationError
from sentinel_fim.cli import main
from sentinel_fim.core.scanner import DirectoryScanner, ExclusionRules, scan_paths
from sentinel_fim.crypto import hasher as hasher_mod
from sentinel_fim.detection.engine import ChangeDetectionEngine, DetectionEventType
from sentinel_fim.detection.models import DetectionReport
from sentinel_fim.monitoring.controller import MonitoringConfig, MonitoringController
from sentinel_fim.monitoring.processor import EventProcessor
from sentinel_fim.monitoring.scheduler import ScheduledScanRunner
from sentinel_fim.monitoring.watcher import (
    DirectoryWatcher,
    RawFilesystemEvent,
    WatcherStartupError,
)
from sentinel_fim.security.baseline_integrity import (
    DEFAULT_ENV_VAR,
    generate_hmac_secret_file,
)
from sentinel_fim.storage.audit import BaselineAuditStore
from sentinel_fim.storage.events import DetectionEventStore

TEST_SECRET = b"phase5-realtime-monitoring-hmac-secret-256bit"


def _setup_monitored_env(
    tmp_path: Path,
    *,
    multi_root: bool = False,
) -> tuple[list[Path], Path, Path, Path]:
    watched_a = tmp_path / "watched_a"
    watched_a.mkdir()
    (watched_a / "base.txt").write_bytes(b"baseline file A")
    (watched_a / "delete_target.txt").write_bytes(b"to be deleted")
    (watched_a / "rename_src.txt").write_bytes(b"unique renameable payload 987654")
    roots = [watched_a]

    if multi_root:
        watched_b = tmp_path / "watched_b"
        watched_b.mkdir()
        (watched_b / "other.txt").write_bytes(b"baseline file B")
        roots.append(watched_b)

    baseline_file = tmp_path / "data" / "baseline.json"
    key_file = tmp_path / "secrets" / "hmac.key"
    db_file = tmp_path / "data" / "sentinel.db"
    generate_hmac_secret_file(key_file)

    manager = BaselineManager(key_file=key_file, prefer_key_file=True)
    manager.create_baseline(scan_paths(roots), baseline_file)
    return roots, baseline_file, key_file, db_file


def test_watcher_startup_shutdown_and_real_filesystem_events(tmp_path: Path) -> None:
    """Verify real Watchdog observer detects create, modify, rename, delete, and nested dirs."""
    roots, baseline_file, key_file, db_file = _setup_monitored_env(tmp_path, multi_root=True)
    watched_a, _watched_b = roots

    reports: list[DetectionReport] = []
    report_lock = threading.Lock()
    event_signal = threading.Event()

    def _on_report(report: DetectionReport, _paths: list[str], _count: int) -> None:
        with report_lock:
            reports.append(report)
            event_signal.set()

    config = MonitoringConfig(
        monitored_paths=roots,
        baseline_file=baseline_file,
        database_path=db_file,
        key_file=key_file,
        prefer_key_file=True,
        recursive=True,
        follow_symlinks=False,
        exclusions=ExclusionRules(directories=(".git",), extensions=(".tmp",)),
        scan_interval_seconds=60.0,
        debounce_seconds=0.15,
        max_queue_size=200,
    )

    controller = MonitoringController(config, on_event_report=_on_report)
    controller.start()
    try:
        health = controller.health_status()
        assert health.running is True
        assert health.observer_alive is True
        assert health.processor_alive is True
        assert health.scheduler_alive is True

        # 1. File creation (inside nested subdir -> tests recursive watching too!)
        nested_dir = watched_a / "nested" / "deep"
        nested_dir.mkdir(parents=True)
        event_signal.clear()
        (nested_dir / "created.txt").write_bytes(b"hello real watchdog")
        assert event_signal.wait(timeout=5.0)
        assert controller.wait_until_idle(timeout=5.0)

        # 2. File modification
        event_signal.clear()
        (watched_a / "base.txt").write_bytes(b"modified real content")
        assert event_signal.wait(timeout=5.0)
        assert controller.wait_until_idle(timeout=5.0)

        # 3. File rename
        event_signal.clear()
        (watched_a / "rename_src.txt").rename(watched_a / "rename_dst.txt")
        assert event_signal.wait(timeout=5.0)
        assert controller.wait_until_idle(timeout=5.0)

        # 4. File deletion
        event_signal.clear()
        (watched_a / "delete_target.txt").unlink()
        assert event_signal.wait(timeout=5.0)
        assert controller.wait_until_idle(timeout=5.0)

        # 5. Excluded file should NOT produce any baseline change finding
        count_before_excluded = len(reports)
        (watched_a / "ignored.tmp").write_bytes(b"temp noise")
        time.sleep(0.35)
        assert controller.wait_until_idle(timeout=2.0)
        assert len(reports) == count_before_excluded

        with report_lock:
            latest = reports[-1]

        event_types = {ev.event_type for ev in latest.events}
        assert DetectionEventType.CREATED in event_types
        assert DetectionEventType.MODIFIED in event_types
        assert DetectionEventType.LIKELY_RENAMED in event_types
        assert DetectionEventType.DELETED in event_types
        # Scoped verification of watched_a must NOT raise false inconclusive for watched_b
        assert latest.statistics.inconclusive_files == 0
    finally:
        final_status = controller.stop(timeout=5.0)

    assert final_status.running is False
    assert final_status.observer_alive is False
    assert final_status.processor_alive is False
    assert final_status.scheduler_alive is False
    assert final_status.events_processed >= 4

    store = DetectionEventStore(db_file)
    sessions = store.list_monitoring_sessions()
    assert len(sessions) == 1
    assert sessions[0].status == "stopped"
    assert sessions[0].stopped_at is not None

    activities = store.list_monitoring_activity(session_id=controller.session_id)
    record_types = {a.record_type for a in activities}
    assert "session_started" in record_types
    assert "event_processed" in record_types
    assert "session_stopped" in record_types


def test_debouncing_coalesces_duplicate_burst_and_atomic_temp_move(
    tmp_path: Path,
) -> None:
    """Verify burst modifications coalesce into 1 run and `.tmp -> target` moves are preserved."""
    watched = tmp_path / "watched"
    watched.mkdir()
    target = watched / "config.txt"
    target.write_bytes(b"v1")

    baseline_file = tmp_path / "data" / "baseline.json"
    key_file = tmp_path / "secrets" / "hmac.key"
    db_file = tmp_path / "data" / "sentinel.db"
    generate_hmac_secret_file(key_file)
    BaselineManager(key_file=key_file, prefer_key_file=True).create_baseline(
        scan_paths(watched), baseline_file
    )

    reports: list[tuple[DetectionReport, int]] = []
    done = threading.Event()

    def _on_report(report: DetectionReport, _paths: list[str], coalesced: int) -> None:
        reports.append((report, coalesced))
        done.set()

    event_store = DetectionEventStore(db_file)
    processor = EventProcessor(
        session_id="mon-debounce-test",
        monitored_roots=[watched.resolve()],
        baseline_file=baseline_file,
        baseline_manager=BaselineManager(key_file=key_file, prefer_key_file=True),
        scanner=DirectoryScanner(exclusions=ExclusionRules(extensions=(".tmp",))),
        detection_engine=ChangeDetectionEngine(),
        event_store=event_store,
        debounce_seconds=0.18,
        max_queue_size=100,
        on_report=_on_report,
    )
    processor.start()
    try:
        # Simulate 5 rapid duplicate notifications for the same root
        now = time.monotonic()
        for i in range(5):
            if i == 4:
                target.write_bytes(b"v2-burst-updated")
            processor.enqueue(
                RawFilesystemEvent(
                    event_type="modified",
                    src_path=target.resolve(),
                    dest_path=None,
                    root_path=watched.resolve(),
                    is_directory=False,
                    observed_at=now + i * 0.01,
                    timestamp_iso="2026-11-29T01:45:00+00:00",
                )
            )
        assert done.wait(timeout=4.0)
        assert processor.wait_until_idle(timeout=4.0)
        assert len(reports) == 1
        assert reports[0][1] == 5
        assert reports[0][0].statistics.modified_files == 1
    finally:
        processor.stop(timeout=4.0)

    # Also test Watchdog handler directly for `.tmp -> real.txt` atomic save preservation
    captured_events: list[RawFilesystemEvent] = []

    class _DummyObserver:
        def schedule(self, handler: Any, path: str, recursive: bool = True) -> None:
            self.handler = handler

        def start(self) -> None:
            return None

        def stop(self) -> None:
            return None

        def join(self, timeout: float | None = None) -> None:
            return None

        def is_alive(self) -> bool:
            return True

    holder: list[_DummyObserver] = []

    def _factory() -> _DummyObserver:
        obs = _DummyObserver()
        holder.append(obs)
        return obs

    watcher = DirectoryWatcher(
        [watched],
        on_event=captured_events.append,
        exclusions=ExclusionRules(extensions=(".tmp",)),
        observer_factory=_factory,
    )
    watcher.start()
    handler = holder[0].handler

    # Excluded `.tmp` create is ignored
    handler.on_any_event(FileCreatedEvent(str(watched / "save.tmp")))
    assert len(captured_events) == 0

    # Excluded `.tmp` moved to tracked `config.txt` MUST NOT be dropped
    handler.on_any_event(FileMovedEvent(str(watched / "save.tmp"), str(target)))
    assert len(captured_events) == 1
    assert captured_events[0].event_type == "moved"
    assert captured_events[0].dest_path == Path(os.path.normpath(str(target)))
    watcher.stop()


def test_queue_overload_drops_excess_and_triggers_overflow_rescan(tmp_path: Path) -> None:
    """Verify bounded queue rejects overflow safely, persists event, and schedules rescan."""
    watched = tmp_path / "watched"
    watched.mkdir()
    target = watched / "data.txt"
    target.write_bytes(b"initial")

    baseline_file = tmp_path / "data" / "baseline.json"
    key_file = tmp_path / "secrets" / "hmac.key"
    db_file = tmp_path / "data" / "sentinel.db"
    generate_hmac_secret_file(key_file)
    BaselineManager(key_file=key_file, prefer_key_file=True).create_baseline(
        scan_paths(watched), baseline_file
    )

    errors: list[tuple[str, str, str]] = []
    reports: list[DetectionReport] = []
    event_store = DetectionEventStore(db_file)
    processor = EventProcessor(
        session_id="mon-overload-test",
        monitored_roots=[watched.resolve()],
        baseline_file=baseline_file,
        baseline_manager=BaselineManager(key_file=key_file, prefer_key_file=True),
        scanner=DirectoryScanner(),
        detection_engine=ChangeDetectionEngine(),
        event_store=event_store,
        debounce_seconds=0.05,
        max_queue_size=2,
        on_report=lambda r, _p, _c: reports.append(r),
        on_error=lambda t, p, m: errors.append((t, p, m)),
    )

    # Enqueue 6 events BEFORE starting worker so bounded queue (maxsize=2) overflows deterministically
    target.write_bytes(b"changed-during-burst")
    now = time.monotonic()
    accepted = 0
    dropped = 0
    for _ in range(6):
        ok = processor.enqueue(
            RawFilesystemEvent(
                event_type="modified",
                src_path=target.resolve(),
                dest_path=None,
                root_path=watched.resolve(),
                is_directory=False,
                observed_at=now,
                timestamp_iso="2026-11-29T01:45:00+00:00",
            )
        )
        if ok:
            accepted += 1
        else:
            dropped += 1

    assert accepted == 2
    assert dropped == 4
    assert any(err[0] == "queue_overload" for err in errors)

    processor.start()
    try:
        assert processor.wait_until_idle(timeout=4.0)
        assert len(reports) >= 1
        assert any(r.statistics.modified_files == 1 for r in reports)
    finally:
        processor.stop(timeout=4.0)

    metrics = processor.metrics()
    assert metrics.events_received == 6
    assert metrics.events_dropped == 4

    activity = event_store.list_monitoring_activity(session_id="mon-overload-test")
    assert any(a.record_type == "queue_dropped" for a in activity)


def test_scheduled_scans_prevent_overlap_and_run_periodically(tmp_path: Path) -> None:
    """Verify periodic scheduled scans run, persist, and skip overlapping runs."""
    roots, baseline_file, key_file, db_file = _setup_monitored_env(tmp_path)
    watched_a = roots[0]

    scan_done = threading.Event()
    reports: list[DetectionReport] = []

    def _on_scan(report: DetectionReport) -> None:
        reports.append(report)
        scan_done.set()

    event_store = DetectionEventStore(db_file)
    scheduler = ScheduledScanRunner(
        session_id="mon-sched-test",
        monitored_roots=roots,
        baseline_file=baseline_file,
        baseline_manager=BaselineManager(key_file=key_file, prefer_key_file=True),
        scanner=DirectoryScanner(),
        detection_engine=ChangeDetectionEngine(),
        event_store=event_store,
        interval_seconds=0.15,
        run_immediately=True,
        on_scan_complete=_on_scan,
    )

    # Test overlap prevention using a blocking scan mock
    scan_entered = threading.Event()
    release_scan = threading.Event()
    real_scan = scheduler.scanner.scan

    def _slow_scan(paths: Any) -> Any:
        scan_entered.set()
        release_scan.wait(timeout=3.0)
        return real_scan(paths)

    scheduler.scanner.scan = _slow_scan  # type: ignore[method-assign]
    t1 = threading.Thread(target=scheduler.run_once, kwargs={"trigger": "test1"})
    t1.start()
    assert scan_entered.wait(timeout=2.0)

    # Second concurrent call while first is still running MUST be skipped
    overlap_res = scheduler.run_once(trigger="overlap")
    assert overlap_res is None
    assert scheduler.metrics().overlapping_scans_skipped == 1

    release_scan.set()
    t1.join(timeout=3.0)
    scheduler.scanner.scan = real_scan  # type: ignore[method-assign]

    # Now run periodic background loop and verify a file edit made without Watchdog is caught!
    (watched_a / "base.txt").write_bytes(b"changed silently")
    scan_done.clear()
    scheduler.start()
    try:
        assert scan_done.wait(timeout=3.0)
    finally:
        scheduler.stop(timeout=3.0)

    assert scheduler.is_alive() is False
    assert scheduler.metrics().scans_completed >= 2
    assert any(r.statistics.modified_files == 1 for r in reports)
    activity = event_store.list_monitoring_activity(session_id="mon-sched-test")
    assert any(a.record_type == "scheduled_scan" for a in activity)


def test_refuses_startup_on_tampered_baseline_or_missing_root(tmp_path: Path) -> None:
    """Verify MonitoringController refuses startup if baseline is tampered or root missing."""
    roots, baseline_file, key_file, db_file = _setup_monitored_env(tmp_path)

    # 1. Missing root fails WatcherStartupError cleanly
    missing_cfg = MonitoringConfig(
        monitored_paths=[tmp_path / "does_not_exist"],
        baseline_file=baseline_file,
        database_path=db_file,
        key_file=key_file,
        prefer_key_file=True,
        scan_interval_seconds=60.0,
    )
    with pytest.raises(WatcherStartupError):
        MonitoringController(missing_cfg).start()

    # 2. Tampered baseline refuses startup with BaselineVerificationError
    baseline_file.write_text(
        baseline_file.read_text(encoding="utf-8").replace("base.txt", "evil.txt"),
        encoding="utf-8",
    )
    tampered_cfg = MonitoringConfig(
        monitored_paths=roots,
        baseline_file=baseline_file,
        database_path=db_file,
        key_file=key_file,
        prefer_key_file=True,
        scan_interval_seconds=60.0,
    )
    with pytest.raises(BaselineVerificationError):
        MonitoringController(tampered_cfg).start()


def test_inaccessible_and_concurrently_changing_files_during_monitoring(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify verification errors / concurrent file writes produce INCONCLUSIVE and keep running."""
    roots, baseline_file, key_file, db_file = _setup_monitored_env(tmp_path)
    watched = roots[0]
    target = watched / "base.txt"

    reports: list[DetectionReport] = []
    done = threading.Event()
    real_open = open
    mutated = False

    class _BusyReader:
        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def read(self, size: int = -1) -> bytes:
            nonlocal mutated
            data = self._inner.read(size)
            if data and not mutated:
                mutated = True
                with real_open(target, "ab") as writer:
                    writer.write(b"MID_WRITE")
            return data

        def fileno(self) -> int:
            return self._inner.fileno()

        def __enter__(self) -> _BusyReader:
            return self

        def __exit__(self, *args: object) -> None:
            self._inner.__exit__(*args)

    def _wrapped_open(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        handle = real_open(file, mode, *args, **kwargs)
        if Path(file) == target.resolve() and mode == "rb":
            return _BusyReader(handle)
        return handle

    monkeypatch.setattr("builtins.open", _wrapped_open)
    monkeypatch.setattr(hasher_mod, "DEFAULT_CHUNK_SIZE", 4)

    config = MonitoringConfig(
        monitored_paths=roots,
        baseline_file=baseline_file,
        database_path=db_file,
        key_file=key_file,
        prefer_key_file=True,
        chunk_size=4,
        scan_interval_seconds=60.0,
        debounce_seconds=0.05,
    )
    controller = MonitoringController(
        config,
        on_scheduled_report=lambda r: (reports.append(r), done.set()),
    )
    controller.start()
    try:
        report = controller.trigger_full_scan()
        assert report is not None
        assert report.statistics.deleted_files == 0
        assert report.statistics.inconclusive_files == 1
        assert controller.health_status().running is True
    finally:
        controller.stop()


def test_observer_failure_is_recorded_and_recovered_cleanly(tmp_path: Path) -> None:
    """Verify observer startup failure cleans up worker threads and logs error to DB."""
    roots, baseline_file, key_file, db_file = _setup_monitored_env(tmp_path)

    class _BrokenObserver:
        def schedule(self, *args: Any, **kwargs: Any) -> None:
            return None

        def start(self) -> None:
            raise OSError("Simulated inotify/ReadDirectoryChangesW startup error")

        def stop(self) -> None:
            return None

        def join(self, timeout: float | None = None) -> None:
            return None

    cfg = MonitoringConfig(
        monitored_paths=roots,
        baseline_file=baseline_file,
        database_path=db_file,
        key_file=key_file,
        prefer_key_file=True,
        scan_interval_seconds=60.0,
    )
    ctrl = MonitoringController(cfg, observer_factory=_BrokenObserver)
    with pytest.raises(WatcherStartupError, match="Failed starting Watchdog observer"):
        ctrl.start()

    assert ctrl.health_status().running is False
    store = DetectionEventStore(db_file)
    sessions = store.list_monitoring_sessions()
    assert len(sessions) == 1
    assert sessions[0].status == "failed"
    activity = store.list_monitoring_activity(session_id=ctrl.session_id)
    assert any(a.record_type == "observer_error" for a in activity)


def test_cli_monitor_bounded_duration_and_tampered_refusal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify CLI `monitor` startup, scheduled scan, JSON output, shutdown, and refusal."""
    monkeypatch.delenv(DEFAULT_ENV_VAR, raising=False)
    roots, baseline_file, key_file, db_file = _setup_monitored_env(tmp_path)
    watched = roots[0]

    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(
        json.dumps(
            {
                "monitoring": {
                    "paths": [str(watched)],
                    "recursive": True,
                    "follow_symlinks": False,
                    "periodic_scan_interval_seconds": 60,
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

    rc_ok = main(
        [
            "monitor",
            "--config",
            str(cfg_path),
            "--interval",
            "30",
            "--debounce",
            "0.1",
            "--initial-scan",
            "--duration",
            "0.25",
        ]
    )
    assert rc_ok == 0
    out_ok = capsys.readouterr().out
    assert "Sentinel FIM Monitoring Started" in out_ok
    assert "[SCHEDULED SCAN]" in out_ok
    assert "Monitoring stopped" in out_ok
    assert key_file.read_text(encoding="utf-8").strip() not in out_ok

    # Verify JSON mode output
    rc_json = main(
        [
            "monitor",
            "--path",
            str(watched),
            "--baseline-file",
            str(baseline_file),
            "--key-file",
            str(key_file),
            "--audit-db",
            str(db_file),
            "--duration",
            "0.15",
            "--json",
        ]
    )
    assert rc_json == 0
    json_lines = [
        json.loads(line)
        for line in capsys.readouterr().out.strip().splitlines()
        if line.strip()
    ]
    assert json_lines[0]["type"] == "session_started"
    assert json_lines[-1]["type"] == "session_stopped"

    # Verify Ctrl+C (KeyboardInterrupt) graceful shutdown via stop-wait hook
    from sentinel_fim import cli as cli_mod

    def _raise_keyboard_interrupt(_duration: float | None) -> None:
        raise KeyboardInterrupt()

    monkeypatch.setattr(cli_mod, "_wait_for_monitor_stop", _raise_keyboard_interrupt)
    rc_ctrlc = main(
        [
            "monitor",
            "--config",
            str(cfg_path),
            "--duration",
            "5",
        ]
    )
    assert rc_ctrlc == 0
    assert "Shutdown requested (Ctrl+C)" in capsys.readouterr().out
    monkeypatch.undo()

    # Verify tampered baseline refuses monitor startup
    baseline_file.write_text(
        baseline_file.read_text(encoding="utf-8").replace("base.txt", "tampered.txt"),
        encoding="utf-8",
    )
    rc_refused = main(["monitor", "--config", str(cfg_path)])
    assert rc_refused == 1
    assert "Refused monitoring startup" in capsys.readouterr().out
