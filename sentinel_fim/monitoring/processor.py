"""Thread-safe event queue, debouncing, and verification processor (Phase 5)."""

from __future__ import annotations

import queue
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Sequence

from sentinel_fim.baseline.manager import BaselineManager, BaselineVerificationError
from sentinel_fim.core.scanner import DirectoryScanner
from sentinel_fim.detection.engine import ChangeDetectionEngine
from sentinel_fim.detection.models import DetectionReport
from sentinel_fim.logging_config import get_logger
from sentinel_fim.monitoring.watcher import RawFilesystemEvent
from sentinel_fim.storage.audit import BaselineAuditEventType, BaselineAuditStore
from sentinel_fim.storage.events import DetectionEventStore

_LOGGER = get_logger("monitoring.processor")

_MAX_TRACKED_PATHS_PER_BATCH = 250


@dataclass(slots=True)
class _PendingRootBatch:
    root_path: Path
    first_seen_at: float
    last_seen_at: float
    event_count: int = 0
    event_types: set[str] = field(default_factory=set)
    sample_paths: list[str] = field(default_factory=list)

    def record(self, event: RawFilesystemEvent) -> None:
        self.last_seen_at = event.observed_at
        self.event_count += 1
        self.event_types.add(event.event_type)
        path_text = str(event.src_path)
        if path_text not in self.sample_paths and len(self.sample_paths) < _MAX_TRACKED_PATHS_PER_BATCH:
            self.sample_paths.append(path_text)
        if event.dest_path is not None:
            dest_text = str(event.dest_path)
            if dest_text not in self.sample_paths and len(self.sample_paths) < _MAX_TRACKED_PATHS_PER_BATCH:
                self.sample_paths.append(dest_text)


@dataclass(frozen=True, slots=True)
class ProcessorMetrics:
    """Thread-safe snapshot of event processor counters."""

    events_received: int
    events_processed: int
    events_dropped: int
    verifications_completed: int
    errors_count: int
    pending_queue_size: int
    pending_debounce_roots: int


class EventProcessor:
    """Debounces queued filesystem notifications and triggers verified integrity checks."""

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
        audit_store: BaselineAuditStore | None = None,
        verification_lock: threading.RLock | None = None,
        debounce_seconds: float = 1.0,
        max_batch_wait_seconds: float | None = None,
        max_queue_size: int = 1000,
        flush_on_stop: bool = True,
        on_report: Callable[[DetectionReport, list[str], int], None] | None = None,
        on_error: Callable[[str, str, str], None] | None = None,
    ) -> None:
        if debounce_seconds < 0:
            raise ValueError("debounce_seconds must be zero or greater.")
        if max_queue_size <= 0:
            raise ValueError("max_queue_size must be a positive integer.")

        self.session_id = session_id
        self.monitored_roots = list(monitored_roots)
        self.baseline_file = Path(baseline_file)
        self.baseline_manager = baseline_manager
        self.scanner = scanner
        self.detection_engine = detection_engine
        self.event_store = event_store
        self.audit_store = audit_store
        self.verification_lock = verification_lock or threading.RLock()
        self.debounce_seconds = float(debounce_seconds)
        self.max_batch_wait_seconds = (
            float(max_batch_wait_seconds)
            if max_batch_wait_seconds is not None
            else max(self.debounce_seconds * 4.0, 2.0)
        )
        self.max_queue_size = max_queue_size
        self.flush_on_stop = flush_on_stop
        self.on_report = on_report
        self.on_error = on_error

        self._queue: queue.Queue[RawFilesystemEvent] = queue.Queue(maxsize=max_queue_size)
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._overflow_rescan_needed = threading.Event()
        self._idle_condition = threading.Condition()
        self._worker_thread: threading.Thread | None = None
        self._verifying = False

        self._metrics_lock = threading.Lock()
        self._events_received = 0
        self._events_processed = 0
        self._events_dropped = 0
        self._verifications_completed = 0
        self._errors_count = 0
        self._pending_debounce_count = 0

    def start(self) -> None:
        """Start the background event-processing worker thread."""
        if self._worker_thread is not None and self._worker_thread.is_alive():
            return
        self._stop_event.clear()
        self._wake_event.clear()
        self._worker_thread = threading.Thread(
            target=self._worker_loop,
            name="sentinel-fim-event-processor",
            daemon=True,
        )
        self._worker_thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        """Signal shutdown and wait for queued event draining within ``timeout``."""
        self._stop_event.set()
        self._wake_event.set()
        thread = self._worker_thread
        if thread is not None:
            thread.join(timeout=timeout)
            if not thread.is_alive():
                self._worker_thread = None

    def is_alive(self) -> bool:
        """Return True if the processor worker thread is currently active."""
        thread = self._worker_thread
        return thread is not None and thread.is_alive()

    def enqueue(self, event: RawFilesystemEvent) -> bool:
        """Queue a Watchdog event without blocking the observer thread."""
        with self._metrics_lock:
            self._events_received += 1

        try:
            self._queue.put_nowait(event)
            self._wake_event.set()
            return True
        except queue.Full:
            with self._metrics_lock:
                self._events_dropped += 1
                self._errors_count += 1
                dropped_total = self._events_dropped
            self._overflow_rescan_needed.set()
            self._wake_event.set()

            message = (
                f"Event queue full (maxsize={self.max_queue_size}); dropped event for "
                f"'{event.src_path}' (total dropped={dropped_total}). Scheduled full rescan."
            )
            _LOGGER.warning(message)
            try:
                self.event_store.record_monitoring_activity(
                    session_id=self.session_id,
                    record_type="queue_dropped",
                    status="queue_overload",
                    path=str(event.src_path),
                    details={"max_queue_size": self.max_queue_size, "total_dropped": dropped_total},
                )
            except Exception as exc:
                _LOGGER.error("Failed persisting queue overflow record: %s", exc)
            if self.on_error is not None:
                self.on_error("queue_overload", str(event.src_path), message)
            return False

    def record_external_error(self, error_type: str, path: str, message: str) -> None:
        """Record an observer or boundary error safely in metrics and SQLite."""
        with self._metrics_lock:
            self._errors_count += 1
        try:
            self.event_store.record_monitoring_activity(
                session_id=self.session_id,
                record_type=error_type,
                status="error",
                path=path or None,
                details={"message": message},
            )
        except Exception as exc:
            _LOGGER.error("Failed persisting monitoring error '%s': %s", error_type, exc)
        if self.on_error is not None:
            self.on_error(error_type, path, message)

    def metrics(self) -> ProcessorMetrics:
        """Return a thread-safe snapshot of queue and processing metrics."""
        with self._metrics_lock:
            return ProcessorMetrics(
                events_received=self._events_received,
                events_processed=self._events_processed,
                events_dropped=self._events_dropped,
                verifications_completed=self._verifications_completed,
                errors_count=self._errors_count,
                pending_queue_size=self._queue.qsize(),
                pending_debounce_roots=self._pending_debounce_count,
            )

    def wait_until_idle(self, timeout: float = 5.0) -> bool:
        """Block until the queue, pending debounce batches, and active verification settle."""
        deadline = time.monotonic() + timeout
        with self._idle_condition:
            while True:
                is_idle = (
                    self._queue.empty()
                    and not self._overflow_rescan_needed.is_set()
                    and not self._verifying
                    and self.metrics().pending_debounce_roots == 0
                )
                if is_idle:
                    return True
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._idle_condition.wait(timeout=min(remaining, 0.05))

    def _drain_queue_into(self, pending_roots: dict[Path, _PendingRootBatch]) -> None:
        while True:
            try:
                event = self._queue.get_nowait()
            except queue.Empty:
                break
            try:
                batch = pending_roots.get(event.root_path)
                if batch is None:
                    batch = _PendingRootBatch(
                        root_path=event.root_path,
                        first_seen_at=event.observed_at,
                        last_seen_at=event.observed_at,
                    )
                    pending_roots[event.root_path] = batch
                batch.record(event)
            finally:
                self._queue.task_done()

        if self._overflow_rescan_needed.is_set():
            self._overflow_rescan_needed.clear()
            now = time.monotonic()
            for root in self.monitored_roots:
                if root not in pending_roots:
                    pending_roots[root] = _PendingRootBatch(
                        root_path=root,
                        first_seen_at=now - self.max_batch_wait_seconds,
                        last_seen_at=now - self.debounce_seconds,
                        event_count=0,
                        event_types={"overflow_rescan"},
                    )
                else:
                    pending_roots[root].first_seen_at = now - self.max_batch_wait_seconds

        with self._metrics_lock:
            self._pending_debounce_count = len(pending_roots)

    def _worker_loop(self) -> None:
        pending_roots: dict[Path, _PendingRootBatch] = {}

        while True:
            self._drain_queue_into(pending_roots)

            now = time.monotonic()
            ready_roots: list[Path] = []
            next_wake_delay: float | None = None

            for root, batch in pending_roots.items():
                quiet_elapsed = now - batch.last_seen_at
                total_elapsed = now - batch.first_seen_at
                is_flushing = self._stop_event.is_set() and self.flush_on_stop

                if (
                    is_flushing
                    or quiet_elapsed >= self.debounce_seconds
                    or total_elapsed >= self.max_batch_wait_seconds
                ):
                    ready_roots.append(root)
                else:
                    wait_quiet = max(0.0, self.debounce_seconds - quiet_elapsed)
                    wait_max = max(0.0, self.max_batch_wait_seconds - total_elapsed)
                    candidate_wait = min(wait_quiet, wait_max)
                    if next_wake_delay is None or candidate_wait < next_wake_delay:
                        next_wake_delay = candidate_wait

            if ready_roots:
                with self._idle_condition:
                    self._verifying = True
                try:
                    for root in sorted(ready_roots):
                        batch = pending_roots.pop(root)
                        with self._metrics_lock:
                            self._pending_debounce_count = len(pending_roots)
                        self._verify_root(batch)
                finally:
                    with self._idle_condition:
                        self._verifying = False
                        self._idle_condition.notify_all()
                continue

            if self._stop_event.is_set():
                if self.flush_on_stop and (not self._queue.empty() or pending_roots):
                    continue
                with self._idle_condition:
                    self._idle_condition.notify_all()
                break

            with self._idle_condition:
                if self._queue.empty() and not pending_roots and not self._overflow_rescan_needed.is_set():
                    self._idle_condition.notify_all()

            wait_timeout = 0.25 if next_wake_delay is None else max(0.01, min(next_wake_delay, 0.25))
            self._wake_event.wait(timeout=wait_timeout)
            self._wake_event.clear()

    def _verify_root(self, batch: _PendingRootBatch) -> None:
        """Verify baseline authenticity, scan affected root, detect changes, and store."""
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
                        f"Baseline verification failed ({verification.status}): {verification.message}"
                    )

                scan_result = self.scanner.scan([batch.root_path])
                report = self.detection_engine.detect(
                    verification,
                    scan_result,
                    scoped_roots=[batch.root_path],
                )
                persisted = self.event_store.record_report(report, include_unchanged=False)
                self.event_store.record_monitoring_activity(
                    session_id=self.session_id,
                    record_type="event_processed",
                    status="completed",
                    path=str(batch.root_path),
                    details={
                        "run_id": report.run_id,
                        "coalesced_events": batch.event_count,
                        "event_types": sorted(batch.event_types),
                        "sample_paths": batch.sample_paths[:20],
                        "persisted_events": persisted,
                        "statistics": report.statistics.to_dict(),
                    },
                )

            with self._metrics_lock:
                self._events_processed += batch.event_count
                self._verifications_completed += 1

            if self.on_report is not None:
                try:
                    self.on_report(report, list(batch.sample_paths), batch.event_count)
                except Exception as exc:  # pragma: no cover - isolate callback failures
                    _LOGGER.warning("Monitoring report callback raised error: %s", exc)
        except Exception as exc:
            with self._metrics_lock:
                self._errors_count += 1
            _LOGGER.error("Verification error for root '%s': %s", batch.root_path, exc)
            try:
                self.event_store.record_monitoring_activity(
                    session_id=self.session_id,
                    record_type="verification_error",
                    status="error",
                    path=str(batch.root_path),
                    details={"error": str(exc), "coalesced_events": batch.event_count},
                )
            except Exception as db_exc:
                _LOGGER.error("Failed persisting verification error: %s", db_exc)
            if self.on_error is not None:
                self.on_error("verification_error", str(batch.root_path), str(exc))
