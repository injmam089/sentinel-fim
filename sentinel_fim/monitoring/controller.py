"""Central real-time monitoring controller orchestrating Watchdog, queue, and scheduler."""

from __future__ import annotations

import math
import threading
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

from sentinel_fim.baseline.manager import BaselineManager, BaselineVerificationError
from sentinel_fim.core.scanner import DirectoryScanner, ExclusionRules
from sentinel_fim.crypto.hasher import DEFAULT_CHUNK_SIZE, validate_chunk_size
from sentinel_fim.detection.engine import ChangeDetectionEngine
from sentinel_fim.detection.models import DetectionReport
from sentinel_fim.logging_config import get_logger
from sentinel_fim.monitoring.processor import EventProcessor
from sentinel_fim.monitoring.scheduler import ScheduledScanRunner
from sentinel_fim.monitoring.watcher import DirectoryWatcher, WatchedTarget
from sentinel_fim.security.baseline_integrity import DEFAULT_ENV_VAR, signature_path_for
from sentinel_fim.storage.audit import BaselineAuditStore
from sentinel_fim.storage.events import DetectionEventStore

MAX_QUEUE_SIZE_LIMIT = 100_000
MAX_DEBOUNCE_SECONDS = 300.0
MAX_SCAN_INTERVAL_SECONDS = 86_400.0 * 30.0

_LOGGER = get_logger("monitoring.controller")


@dataclass(frozen=True, slots=True)
class MonitoringConfig:
    """Configuration parameters governing a real-time monitoring session."""

    monitored_paths: list[Path]
    baseline_file: Path
    database_path: Path
    key_file: Path | None = None
    env_var: str | None = DEFAULT_ENV_VAR
    prefer_key_file: bool = False
    recursive: bool = True
    follow_symlinks: bool = False
    exclusions: ExclusionRules = ExclusionRules()
    chunk_size: int = DEFAULT_CHUNK_SIZE
    scan_interval_seconds: float | None = 300.0
    debounce_seconds: float = 1.0
    max_batch_wait_seconds: float | None = None
    max_queue_size: int = 1000
    run_initial_scan: bool = False
    log_file: Path | None = None


@dataclass(frozen=True, slots=True)
class MonitoringHealthStatus:
    """Thread-safe live health and metrics snapshot of the monitoring session."""

    session_id: str
    running: bool
    observer_alive: bool
    processor_alive: bool
    scheduler_alive: bool
    monitored_roots: list[str]
    events_received: int
    events_processed: int
    events_dropped: int
    verifications_completed: int
    scheduled_scans_completed: int
    overlapping_scans_skipped: int
    errors_count: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize status into JSON-compatible primitives."""
        return asdict(self)


class MonitoringController:
    """Coordinates baseline verification, Watchdog observation, event processing, and periodic scans."""

    def __init__(
        self,
        config: MonitoringConfig,
        *,
        on_event_report: Callable[[DetectionReport, list[str], int], None] | None = None,
        on_scheduled_report: Callable[[DetectionReport], None] | None = None,
        on_error: Callable[[str, str, str], None] | None = None,
        observer_factory: Callable[[], Any] | None = None,
    ) -> None:
        validate_chunk_size(config.chunk_size)
        if not config.monitored_paths:
            raise ValueError("monitored_paths must contain at least one path.")
        for candidate in [config.baseline_file, config.database_path, *config.monitored_paths]:
            if "\x00" in str(candidate):
                raise ValueError("Monitoring paths must not contain NUL bytes.")
        if (
            isinstance(config.debounce_seconds, bool)
            or not isinstance(config.debounce_seconds, (int, float))
            or not math.isfinite(float(config.debounce_seconds))
            or config.debounce_seconds < 0
            or config.debounce_seconds > MAX_DEBOUNCE_SECONDS
        ):
            raise ValueError(
                f"debounce_seconds must be a finite number between 0 and {MAX_DEBOUNCE_SECONDS}."
            )
        if (
            isinstance(config.max_queue_size, bool)
            or not isinstance(config.max_queue_size, int)
            or config.max_queue_size <= 0
            or config.max_queue_size > MAX_QUEUE_SIZE_LIMIT
        ):
            raise ValueError(
                f"max_queue_size must be a positive integer <= {MAX_QUEUE_SIZE_LIMIT}."
            )
        if config.scan_interval_seconds is not None and (
            isinstance(config.scan_interval_seconds, bool)
            or not isinstance(config.scan_interval_seconds, (int, float))
            or not math.isfinite(float(config.scan_interval_seconds))
            or config.scan_interval_seconds <= 0
            or config.scan_interval_seconds > MAX_SCAN_INTERVAL_SECONDS
        ):
            raise ValueError(
                f"scan_interval_seconds must be a finite number between 0 and {MAX_SCAN_INTERVAL_SECONDS}, or None."
            )
        if config.max_batch_wait_seconds is not None and (
            isinstance(config.max_batch_wait_seconds, bool)
            or not isinstance(config.max_batch_wait_seconds, (int, float))
            or not math.isfinite(float(config.max_batch_wait_seconds))
            or config.max_batch_wait_seconds < 0
            or config.max_batch_wait_seconds > MAX_DEBOUNCE_SECONDS
        ):
            raise ValueError(
                f"max_batch_wait_seconds must be a finite non-negative number <= {MAX_DEBOUNCE_SECONDS}, or None."
            )

        self.config = config
        self.session_id = f"mon-{uuid.uuid4().hex[:12]}"
        self._on_event_report = on_event_report
        self._on_scheduled_report = on_scheduled_report
        self._on_error = on_error
        self._observer_factory = observer_factory

        self._lifecycle_lock = threading.RLock()
        self._verification_lock = threading.RLock()
        self._running = False

        self.audit_store = BaselineAuditStore(config.database_path)
        self.event_store = DetectionEventStore(config.database_path)
        self.baseline_manager = BaselineManager(
            env_var=config.env_var,
            key_file=config.key_file,
            prefer_key_file=config.prefer_key_file,
            audit_store=self.audit_store,
        )
        self.scanner = DirectoryScanner(
            recursive=config.recursive,
            follow_symlinks=config.follow_symlinks,
            exclusions=config.exclusions,
            chunk_size=config.chunk_size,
        )
        self.detection_engine = ChangeDetectionEngine()

        self._watcher: DirectoryWatcher | None = None
        self._processor: EventProcessor | None = None
        self._scheduler: ScheduledScanRunner | None = None
        self._targets: list[WatchedTarget] = []

    @property
    def monitored_roots(self) -> list[Path]:
        """Return resolved monitored root paths once started (or configured paths before start)."""
        if self._targets:
            return [t.configured_root for t in self._targets]
        return list(self.config.monitored_paths)

    def _internal_exclude_paths(self) -> list[Path]:
        """Exclude Sentinel FIM's own runtime files from triggering self-monitoring loops."""
        db_path = self.config.database_path
        paths: list[Path] = [
            self.config.baseline_file,
            signature_path_for(self.config.baseline_file),
            db_path,
            Path(f"{db_path}-wal"),
            Path(f"{db_path}-shm"),
            Path(f"{db_path}-journal"),
        ]
        if self.config.key_file is not None:
            paths.append(self.config.key_file)
        if self.config.log_file is not None:
            paths.append(self.config.log_file)
        return paths

    def start(self) -> list[WatchedTarget]:
        """Verify baseline, validate directories, and start all monitoring workers."""
        with self._lifecycle_lock:
            if self._running:
                return list(self._targets)

            # 1. Verify baseline authenticity BEFORE starting monitoring
            verification = self.baseline_manager.verify_and_load(
                self.config.baseline_file,
                record_audit=True,
            )
            if not verification.verified or verification.document is None:
                try:
                    self.event_store.record_monitoring_activity(
                        session_id=self.session_id,
                        record_type="startup_refused",
                        status=str(verification.status),
                        path=str(self.config.baseline_file),
                        details={"message": verification.message},
                    )
                except Exception:
                    pass
                raise BaselineVerificationError(
                    f"Refused to start monitoring: baseline verification failed "
                    f"({verification.status}): {verification.message}"
                )

            # 2. Validate monitored paths & prepare watcher
            watcher = DirectoryWatcher(
                self.config.monitored_paths,
                on_event=self._dispatch_watcher_event,
                on_error=self._dispatch_watcher_error,
                recursive=self.config.recursive,
                follow_symlinks=self.config.follow_symlinks,
                exclusions=self.config.exclusions,
                internal_exclude_paths=self._internal_exclude_paths(),
                observer_factory=self._observer_factory,
            )

            # Validate targets eagerly before opening session/threads
            validated_targets: list[WatchedTarget] = []
            from sentinel_fim.monitoring.watcher import validate_watch_target

            for raw_path in self.config.monitored_paths:
                validated_targets.append(
                    validate_watch_target(
                        raw_path,
                        recursive=self.config.recursive,
                        follow_symlinks=self.config.follow_symlinks,
                    )
                )
            resolved_roots = [t.configured_root for t in validated_targets]

            # 3. Record monitoring session startup
            self.event_store.start_monitoring_session(
                session_id=self.session_id,
                monitored_roots=[str(r) for r in resolved_roots],
                baseline_path=self.config.baseline_file,
                scan_interval_seconds=self.config.scan_interval_seconds,
                debounce_seconds=self.config.debounce_seconds,
            )

            # 4. Initialize processor and scheduler
            processor = EventProcessor(
                session_id=self.session_id,
                monitored_roots=resolved_roots,
                baseline_file=self.config.baseline_file,
                baseline_manager=self.baseline_manager,
                scanner=self.scanner,
                detection_engine=self.detection_engine,
                event_store=self.event_store,
                audit_store=self.audit_store,
                verification_lock=self._verification_lock,
                debounce_seconds=self.config.debounce_seconds,
                max_batch_wait_seconds=self.config.max_batch_wait_seconds,
                max_queue_size=self.config.max_queue_size,
                on_report=self._on_event_report,
                on_error=self._on_error,
            )
            scheduler: ScheduledScanRunner | None = None
            if self.config.scan_interval_seconds is not None:
                scheduler = ScheduledScanRunner(
                    session_id=self.session_id,
                    monitored_roots=resolved_roots,
                    baseline_file=self.config.baseline_file,
                    baseline_manager=self.baseline_manager,
                    scanner=self.scanner,
                    detection_engine=self.detection_engine,
                    event_store=self.event_store,
                    interval_seconds=self.config.scan_interval_seconds,
                    audit_store=self.audit_store,
                    verification_lock=self._verification_lock,
                    run_immediately=self.config.run_initial_scan,
                    on_scan_complete=self._on_scheduled_report,
                    on_error=self._on_error,
                )

            try:
                processor.start()
                self._processor = processor
                self._targets = watcher.start()
                self._watcher = watcher
                if scheduler is not None:
                    scheduler.start()
                self._scheduler = scheduler
                self._running = True
            except Exception as exc:
                watcher.stop(timeout=2.0)
                if scheduler is not None:
                    scheduler.stop(timeout=2.0)
                processor.stop(timeout=2.0)
                self._watcher = None
                self._scheduler = None
                self._processor = None
                self._running = False
                try:
                    self.event_store.record_monitoring_activity(
                        session_id=self.session_id,
                        record_type="observer_error",
                        status="startup_failed",
                        path="",
                        details={"error": str(exc)},
                    )
                    self.event_store.finish_monitoring_session(
                        session_id=self.session_id,
                        status="failed",
                        errors_count=1,
                    )
                except Exception:
                    pass
                raise

            _LOGGER.info(
                "Monitoring session=%s started across %d root(s).",
                self.session_id,
                len(self._targets),
            )
            return list(self._targets)

    def _dispatch_watcher_event(self, event: Any) -> None:
        processor = self._processor
        if processor is not None:
            processor.enqueue(event)

    def _dispatch_watcher_error(self, error_type: str, path: str, message: str) -> None:
        processor = self._processor
        if processor is not None:
            processor.record_external_error(error_type, path, message)
        else:
            try:
                self.event_store.record_monitoring_activity(
                    session_id=self.session_id,
                    record_type=error_type,
                    status="error",
                    path=path or None,
                    details={"message": message},
                )
            except Exception:
                pass
            if self._on_error is not None:
                self._on_error(error_type, path, message)

    def wait_until_idle(self, timeout: float = 5.0) -> bool:
        """Wait until queued/debounced Watchdog events finish processing."""
        processor = self._processor
        if processor is None:
            return True
        return processor.wait_until_idle(timeout=timeout)

    def trigger_full_scan(self) -> DetectionReport | None:
        """Manually trigger one full integrity scan via the scheduler if enabled."""
        scheduler = self._scheduler
        if scheduler is not None:
            return scheduler.run_once(trigger="manual")
        return None

    def health_status(self) -> MonitoringHealthStatus:
        """Return live health and metrics across all monitoring components."""
        proc_metrics = self._processor.metrics() if self._processor is not None else None
        sched_metrics = self._scheduler.metrics() if self._scheduler is not None else None

        return MonitoringHealthStatus(
            session_id=self.session_id,
            running=self._running,
            observer_alive=self._watcher.is_alive() if self._watcher is not None else False,
            processor_alive=self._processor.is_alive() if self._processor is not None else False,
            scheduler_alive=self._scheduler.is_alive() if self._scheduler is not None else False,
            monitored_roots=[str(r) for r in self.monitored_roots],
            events_received=proc_metrics.events_received if proc_metrics else 0,
            events_processed=proc_metrics.events_processed if proc_metrics else 0,
            events_dropped=proc_metrics.events_dropped if proc_metrics else 0,
            verifications_completed=proc_metrics.verifications_completed if proc_metrics else 0,
            scheduled_scans_completed=sched_metrics.scans_completed if sched_metrics else 0,
            overlapping_scans_skipped=sched_metrics.overlapping_scans_skipped if sched_metrics else 0,
            errors_count=(
                (proc_metrics.errors_count if proc_metrics else 0)
                + (sched_metrics.errors_count if sched_metrics else 0)
            ),
        )

    def stop(self, timeout: float = 5.0) -> MonitoringHealthStatus:
        """Gracefully shut down watcher, scheduler, and processor without losing DB state."""
        with self._lifecycle_lock:
            was_running = self._running
            self._running = False

            watcher = self._watcher
            scheduler = self._scheduler
            processor = self._processor

            if watcher is not None:
                watcher.stop(timeout=timeout)
            if scheduler is not None:
                scheduler.stop(timeout=timeout)
            if processor is not None:
                processor.stop(timeout=timeout)

            proc_metrics = processor.metrics() if processor is not None else None
            sched_metrics = scheduler.metrics() if scheduler is not None else None
            total_errors = (
                (proc_metrics.errors_count if proc_metrics else 0)
                + (sched_metrics.errors_count if sched_metrics else 0)
            )

            if was_running:
                try:
                    self.event_store.finish_monitoring_session(
                        session_id=self.session_id,
                        status="stopped",
                        events_received=proc_metrics.events_received if proc_metrics else 0,
                        events_processed=proc_metrics.events_processed if proc_metrics else 0,
                        events_dropped=proc_metrics.events_dropped if proc_metrics else 0,
                        scheduled_scans_completed=sched_metrics.scans_completed if sched_metrics else 0,
                        errors_count=total_errors,
                    )
                except Exception as exc:
                    _LOGGER.error("Failed finalizing monitoring session in SQLite: %s", exc)

            final_status = MonitoringHealthStatus(
                session_id=self.session_id,
                running=False,
                observer_alive=False,
                processor_alive=False,
                scheduler_alive=False,
                monitored_roots=[str(r) for r in self.monitored_roots],
                events_received=proc_metrics.events_received if proc_metrics else 0,
                events_processed=proc_metrics.events_processed if proc_metrics else 0,
                events_dropped=proc_metrics.events_dropped if proc_metrics else 0,
                verifications_completed=proc_metrics.verifications_completed if proc_metrics else 0,
                scheduled_scans_completed=sched_metrics.scans_completed if sched_metrics else 0,
                overlapping_scans_skipped=sched_metrics.overlapping_scans_skipped if sched_metrics else 0,
                errors_count=total_errors,
            )

            self._watcher = None
            self._scheduler = None
            self._processor = None
            _LOGGER.info("Monitoring session=%s stopped cleanly.", self.session_id)
            return final_status

    def __enter__(self) -> MonitoringController:
        self.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.stop()
