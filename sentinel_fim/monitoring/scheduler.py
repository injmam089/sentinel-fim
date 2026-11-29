"""Periodic scheduled integrity scan runner for Sentinel FIM (Phase 5)."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Sequence

from sentinel_fim.baseline.manager import BaselineManager, BaselineVerificationError
from sentinel_fim.core.scanner import DirectoryScanner
from sentinel_fim.detection.engine import ChangeDetectionEngine
from sentinel_fim.detection.models import DetectionReport
from sentinel_fim.logging_config import get_logger
from sentinel_fim.storage.audit import BaselineAuditEventType, BaselineAuditStore
from sentinel_fim.storage.events import DetectionEventStore

_LOGGER = get_logger("monitoring.scheduler")


@dataclass(frozen=True, slots=True)
class SchedulerMetrics:
    """Thread-safe snapshot of scheduled full-scan execution counters."""

    scans_completed: int
    overlapping_scans_skipped: int
    missed_or_delayed_intervals: int
    errors_count: int


class ScheduledScanRunner:
    """Runs non-overlapping periodic full integrity scans across all monitored roots."""

    def __init__(
        self,
        *,
        session_id: str,
        monitored_roots: Sequence[Path],
        baseline_file: Path,
        baseline_manager: BaselineManager,
        scanner: DirectoryScanner,
        detection_engine: ChangeDetectionEngine,
        event_store: DetectionEventStore,
        interval_seconds: float,
        audit_store: BaselineAuditStore | None = None,
        verification_lock: threading.RLock | None = None,
        run_immediately: bool = False,
        on_scan_complete: Callable[[DetectionReport], None] | None = None,
        on_error: Callable[[str, str, str], None] | None = None,
    ) -> None:
        if isinstance(interval_seconds, bool) or interval_seconds <= 0:
            raise ValueError("interval_seconds must be a positive number.")

        self.session_id = session_id
        self.monitored_roots = list(monitored_roots)
        self.baseline_file = Path(baseline_file)
        self.baseline_manager = baseline_manager
        self.scanner = scanner
        self.detection_engine = detection_engine
        self.event_store = event_store
        self.interval_seconds = float(interval_seconds)
        self.audit_store = audit_store
        self.verification_lock = verification_lock or threading.RLock()
        self.run_immediately = run_immediately
        self.on_scan_complete = on_scan_complete
        self.on_error = on_error

        self._stop_event = threading.Event()
        self._scan_in_progress_lock = threading.Lock()
        self._metrics_lock = threading.Lock()
        self._thread: threading.Thread | None = None

        self._scans_completed = 0
        self._overlapping_scans_skipped = 0
        self._missed_or_delayed_intervals = 0
        self._errors_count = 0

    def start(self) -> None:
        """Start the periodic scheduler thread."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._scheduler_loop,
            name="sentinel-fim-scheduler",
            daemon=True,
        )
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        """Wake the scheduler sleep immediately and wait for thread termination."""
        self._stop_event.set()
        thread = self._thread
        if thread is not None:
            thread.join(timeout=timeout)
            if not thread.is_alive():
                self._thread = None

    def is_alive(self) -> bool:
        """Return True if the periodic scheduler thread is running."""
        thread = self._thread
        return thread is not None and thread.is_alive()

    def metrics(self) -> SchedulerMetrics:
        """Return a thread-safe snapshot of scheduler metrics."""
        with self._metrics_lock:
            return SchedulerMetrics(
                scans_completed=self._scans_completed,
                overlapping_scans_skipped=self._overlapping_scans_skipped,
                missed_or_delayed_intervals=self._missed_or_delayed_intervals,
                errors_count=self._errors_count,
            )

    def run_once(self, *, trigger: str = "scheduled") -> DetectionReport | None:
        """Execute one full integrity scan unless another full scan is already running."""
        if not self._scan_in_progress_lock.acquire(blocking=False):
            with self._metrics_lock:
                self._overlapping_scans_skipped += 1
            _LOGGER.warning("Skipped overlapping scheduled scan (trigger=%s).", trigger)
            return None

        try:
            with self.verification_lock:
                verification = self.baseline_manager.verify_and_load(
                    self.baseline_file,
                    record_audit=False,
                )
                if not verification.verified or verification.document is None:
                    if self.audit_store is not None:
                        self.audit_store.record_event(
                            event_type=BaselineAuditEventType.BASELINE_VERIFICATION_FAILED,
                            baseline_path=self.baseline_file,
                            status=str(verification.status),
                            details=verification.message,
                        )
                    raise BaselineVerificationError(
                        f"Scheduled scan refused: baseline verification failed "
                        f"({verification.status}): {verification.message}"
                    )

                scan_result = self.scanner.scan(self.monitored_roots)
                report = self.detection_engine.detect(
                    verification,
                    scan_result,
                    scoped_roots=None,
                )
                persisted = self.event_store.record_report(report, include_unchanged=False)
                self.event_store.record_monitoring_activity(
                    session_id=self.session_id,
                    record_type="scheduled_scan",
                    status="completed",
                    path=str(self.baseline_file),
                    details={
                        "trigger": trigger,
                        "run_id": report.run_id,
                        "persisted_events": persisted,
                        "statistics": report.statistics.to_dict(),
                    },
                )

            with self._metrics_lock:
                self._scans_completed += 1

            if self.on_scan_complete is not None:
                try:
                    self.on_scan_complete(report)
                except Exception as exc:  # pragma: no cover - isolate callback failures
                    _LOGGER.warning("Scheduled scan callback raised error: %s", exc)

            return report
        except Exception as exc:
            with self._metrics_lock:
                self._errors_count += 1
            _LOGGER.error("Scheduled scan failed (trigger=%s): %s", trigger, exc)
            try:
                self.event_store.record_monitoring_activity(
                    session_id=self.session_id,
                    record_type="scheduled_scan_error",
                    status="error",
                    path=str(self.baseline_file),
                    details={"trigger": trigger, "error": str(exc)},
                )
            except Exception as db_exc:
                _LOGGER.error("Failed persisting scheduled scan error: %s", db_exc)
            if self.on_error is not None:
                self.on_error("scheduled_scan_error", str(self.baseline_file), str(exc))
            return None
        finally:
            self._scan_in_progress_lock.release()

    def _scheduler_loop(self) -> None:
        if self.run_immediately and not self._stop_event.is_set():
            self.run_once(trigger="startup")

        next_run_at = time.monotonic() + self.interval_seconds

        while not self._stop_event.is_set():
            remaining = next_run_at - time.monotonic()
            if remaining > 0:
                if self._stop_event.wait(timeout=remaining):
                    break

            if self._stop_event.is_set():
                break

            lateness = time.monotonic() - next_run_at
            if lateness > self.interval_seconds * 0.5:
                with self._metrics_lock:
                    self._missed_or_delayed_intervals += 1

            self.run_once(trigger="scheduled")
            next_run_at = time.monotonic() + self.interval_seconds
